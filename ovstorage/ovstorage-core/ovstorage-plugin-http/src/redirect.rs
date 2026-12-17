// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::*;
use ovstorage_plugin::content_cache::reqwest::checksum::{
    StreamingVerifier, goog_hash_value, verified_stream,
};
use ovstorage_plugin::content_cache::reqwest::resource::{Presign, same_http_resource};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, UNIX_EPOCH};

use ovstorage_plugin::content_cache::reqwest::parallel::{
    self, ParallelRead, ParallelReadConfig, PartAnswer, PartGuard, PartLimiter, PartSender,
};
pub(crate) use ovstorage_plugin::content_cache::reqwest::parallel::{
    ContentRange as ParsedContentRange, parse_content_range,
};
use ovstorage_plugin::content_cache::{
    CacheStatus, ContentCache, RequestClass, Route, parse_s3_checksum, route_label,
};

/// Consecutive failures traced to the content-cache proxy hop (see
/// [`is_proxy_hop_failure`]) before the dead-proxy latch trips. Four rules out a single lost
/// SYN, one dropped connection or one proxy restart mid-attempt, and is small
/// enough that a genuinely black-holed proxy is recognised inside a single
/// read's retry budget.
const DEAD_PROXY_FAILURE_THRESHOLD: u32 = 4;

/// Window within which the consecutive failures must fall to count as one
/// outage. It must exceed `DEAD_PROXY_FAILURE_THRESHOLD * CONNECT_TIMEOUT` plus
/// backoff, otherwise a black-holed proxy — the very case the latch exists
/// for — could never accumulate enough failures to trip it.
const DEAD_PROXY_FAILURE_WINDOW: Duration = Duration::from_secs(120);

/// How long the latch stays open. While open, every *new* cache-routed follow
/// fails fast with `Transient`; the first follow after the cool-down is the
/// probe that either heals the latch or re-arms it.
const DEAD_PROXY_COOLDOWN: Duration = Duration::from_secs(30);

/// Per-follower HTTP clients and per-origin limits for parallel reads.
#[derive(Clone)]
pub struct RedirectTransport {
    direct: reqwest::Client,
    via_cache: Option<CacheRoute>,
    parallel: PartLimiter,
}

/// The cache-routed client, the proxy it was built for, and the dead-proxy
/// latch guarding that hop. The latch is shared by every clone of the
/// transport (the resume engine clones one into each stream), so the whole
/// follower agrees on whether the proxy is reachable.
#[derive(Clone)]
struct CacheRoute {
    client: CacheClient,
    cache: ContentCache,
    latch: Arc<DeadProxyLatch>,
}

impl RedirectTransport {
    /// Build direct and optional cache-routed HTTP clients with default
    /// parallel reads. A layer whose operators set the part size and limit
    /// builds its transport with [`Self::with_parallel_reads`] instead.
    pub fn new(cache: Option<ContentCache>) -> Result<Self> {
        Self::with_parallel_reads(cache, ParallelReadConfig::default())
    }

    /// Configure the part size and per-origin concurrency shared by this transport's clones.
    pub fn with_parallel_reads(
        cache: Option<ContentCache>,
        config: ParallelReadConfig,
    ) -> Result<Self> {
        Self::with_dead_proxy_policy(cache, DeadProxyPolicy::DEFAULT, config)
    }

    /// The process-wide direct transport behind the transport-less entry points.
    fn shared_direct() -> &'static Self {
        static DIRECT: OnceLock<RedirectTransport> = OnceLock::new();
        DIRECT.get_or_init(|| Self::new(None).expect("reqwest client init"))
    }

    fn with_dead_proxy_policy(
        cache: Option<ContentCache>,
        policy: DeadProxyPolicy,
        config: ParallelReadConfig,
    ) -> Result<Self> {
        // The direct client keeps the transport-less entry points' defaults
        // ([`Self::shared_direct`]): configuring a cache must not change how
        // a request that never meets it is sent. The short proxy-hop
        // timeouts belong to the cache client alone.
        let direct = ovstorage_http::client_builder()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(redirect_transport_init_error)?;
        let via_cache = cache
            .map(|cache| {
                // The proxy-hop connect and read timeouts come with the
                // cache client.
                let client = CacheClient::new(
                    ovstorage_http::client_builder().redirect(reqwest::redirect::Policy::none()),
                    &cache,
                )?;
                Ok::<_, Error>(CacheRoute {
                    client,
                    cache,
                    latch: Arc::new(DeadProxyLatch::new(policy)),
                })
            })
            .transpose()?;
        Ok(Self {
            direct,
            via_cache,
            parallel: PartLimiter::new(config),
        })
    }

    pub(crate) fn parallel(&self) -> &PartLimiter {
        &self.parallel
    }

    /// Restrict delegated reads to the same backend opt-in as direct requests.
    /// Excluded backends keep their direct transport when they delegate bytes.
    ///
    /// # Errors
    /// Propagates descriptor/root lookup errors needed to resolve cache routing.
    pub async fn for_source(
        &self,
        inner: &dyn ovstorage_plugin::Layer,
        address: &url::Url,
        extensions: &ovstorage_plugin::Extensions,
        cancel: Option<ovstorage_plugin::CancellationToken>,
    ) -> Result<Self> {
        if self.via_cache.is_none() {
            return Ok(self.clone());
        }
        let kinds = inner.list_kinds(extensions)?;
        let root = inner.root_info_for(address, extensions, cancel).await;
        let eligible = ovstorage_plugin::content_cache::source_is_cache_eligible(&kinds, &root)?;
        let mut transport = self.clone();
        if !eligible {
            transport.via_cache = None;
        }
        Ok(transport)
    }

    /// The cache route when a request of `class` to `origin` is routed
    /// through the content cache and one is configured; `None` means the
    /// request goes direct. `header_authorized` says the request's grant
    /// travels in its headers, which sends a payload direct, and so does a
    /// plain-`http` origin (`RequestClass::route_to`). Writes are direct
    /// whatever they carry, so their callers pass `false`.
    fn cache_route(
        &self,
        class: RequestClass,
        origin: &Url,
        header_authorized: bool,
    ) -> Option<&CacheRoute> {
        match (class.route_to(origin, header_authorized), &self.via_cache) {
            (Route::ContentCache, Some(route)) => Some(route),
            _ => None,
        }
    }

    /// The cache route following the read `redirect` takes: this transport
    /// has one, the redirect is to an `https` origin, and it carries no
    /// grant in its headers.
    fn read_cache_route(&self, redirect: &ReadRedirect) -> Option<&CacheRoute> {
        let origin = Url::parse(&redirect.request.url).ok()?;
        self.cache_route(
            RequestClass::Data,
            &origin,
            read_redirect_authorizes_in_headers(redirect),
        )
    }

    /// Whether following the read `redirect` takes the cache route
    /// ([`Self::read_cache_route`]).
    pub(crate) fn routes_read_through_cache(&self, redirect: &ReadRedirect) -> bool {
        self.read_cache_route(redirect).is_some()
    }

    /// Start a request. Every request is built on the direct client; the
    /// client it is sent on is chosen when it is sent ([`Self::send`]).
    fn request(&self, method: reqwest::Method, url: &str) -> reqwest::RequestBuilder {
        self.direct.request(method, url)
    }

    /// Refuse a cache-routed follow while the dead-proxy latch is open, or
    /// while another follow holds its half-open probe slot. Direct routes are
    /// never gated: the latch describes one proxy, not the origins.
    ///
    /// `Some` is the probe slot this follow was admitted on; the caller holds
    /// it until the follow has its verdict (see [`ProbeSlot`]).
    fn ensure_route_open(&self, redirect: &ReadRedirect) -> Result<Option<ProbeSlot>> {
        match self.read_cache_route(redirect) {
            Some(route) => route.latch.admit(&route.cache.proxy),
            None => Ok(None),
        }
    }

    /// Send a request on the route its class takes, through the cache client
    /// (which rewrites it for the proxy hop) or direct, feeding the
    /// dead-proxy latch when the cache hop was used: a response of any status
    /// (a `502` for an unreachable origin included) proves the proxy
    /// reachable, and a failure traced to the proxy hop counts against it
    /// ([`is_proxy_hop_failure`]). Any other failure, a timeout waiting for
    /// the headers above all, still fails the request but tells the latch
    /// nothing either way. A request the cache client refuses never left the
    /// process and leaves the latch alone. Failures after the headers never
    /// reach this arm; they surface on the body stream, where the resume
    /// engine owns them.
    async fn send(
        &self,
        request: reqwest::Request,
        class: RequestClass,
        header_authorized: bool,
    ) -> Result<reqwest::Response> {
        let Some(route) = self.cache_route(class, request.url(), header_authorized) else {
            return self
                .direct
                .execute(request)
                .await
                .map_err(reqwest_transient_error);
        };
        let result = route.client.send(request, class).await?;
        match &result {
            Ok(_) => route.latch.record_success(&route.cache.proxy),
            Err(error) if is_proxy_hop_failure(error) => {
                route.latch.record_failure(&route.cache.proxy);
            }
            Err(_) => {}
        }
        result.map_err(reqwest_transient_error)
    }

    /// Report what the cache said about one hop: the per-hop debug event
    /// every cache-routed client emits and the `redirect_follower` series of
    /// the shared counter. `origin` is the redirect URL as minted, before
    /// `send` rewrote the request for the proxy, so the event names the
    /// origin and never the cleartext transmit form or the presigned query.
    fn observe_response(
        &self,
        response: &reqwest::Response,
        class: RequestClass,
        header_authorized: bool,
        method: &reqwest::Method,
        origin: &Url,
    ) {
        if self.cache_route(class, origin, header_authorized).is_none() {
            return;
        }
        let status =
            CacheStatus::from_headers(response.headers().iter().filter_map(|(name, value)| {
                value.to_str().ok().map(|value| (name.as_str(), value))
            }));
        // `content_cache.status` is the bounded label here where the plugins
        // log the header verbatim: the follower's observers read this field in
        // the counter's vocabulary. Aligning the two is a change to that
        // contract, made on its own rather than folded into this event.
        tracing::debug!(
            content_cache.status = %status.label(),
            content_cache.via = %status.via_or_none(),
            content_cache.age = %status.age_or_none(),
            http.method = %method,
            http.version = ?response.version(),
            url = %ovstorage_plugin::RedactedUrl(origin),
            "redirect_follower: content-cache response"
        );
        status.record_metric_for(route_label::REDIRECT_FOLLOWER);
    }
}

fn redirect_transport_init_error(error: reqwest::Error) -> Error {
    Error::new(
        ErrorCode::Internal,
        format!("redirect HTTP client initialization failed: {error}"),
    )
}

/// Whether a cache-routed request that got no response failed on the proxy
/// hop itself. Only these failures count against the dead-proxy latch:
///
/// - **No connection to the proxy** (`is_connect`): a refused or timed-out
///   connect, a failed DNS lookup of the proxy host, or a failed TLS
///   handshake with an `https://` proxy. reqwest reports every failure of its
///   connector this way, the connect timeout included.
/// - **The proxy dropped the connection before answering**: any other
///   request error that is not a timeout, such as a connection closed or
///   reset before a status line, or a reply that is not HTTP. The cache client
///   sends nothing but plain-HTTP requests to the proxy, so the proxy is the
///   only peer that can have done it.
///
/// A timeout on an open connection, the wait for response headers above all,
/// is left out. The proxy holds the request while it fetches from the origin,
/// so a slow origin behind a healthy proxy runs out the same clock a hung
/// proxy does, and counting it would fail every other read fast for a
/// cool-down over one slow object. The price is that a proxy which accepts
/// connections and never answers is not latched: each read waits out its own
/// header deadline instead. A builder error never left the process.
fn is_proxy_hop_failure(error: &reqwest::Error) -> bool {
    error.is_connect() || (error.is_request() && !error.is_timeout())
}

/// Circuit breaker for the content-cache proxy hop.
///
/// After [`DeadProxyPolicy::threshold`] consecutive proxy-hop failures
/// ([`is_proxy_hop_failure`]) inside [`DeadProxyPolicy::window`], the latch opens for
/// [`DeadProxyPolicy::cooldown`]: every cache-routed follow (and mid-stream
/// resume) that *starts* while it is open fails immediately with `Transient`,
/// naming the proxy, without a connection attempt. When the cool-down ends the
/// latch is half-open: exactly one new follow is admitted as the probe and
/// holds the [`ProbeSlot`], and every other new follow keeps failing fast
/// until the probe has a verdict, so a busy client does not hit a recovering
/// proxy with a burst the instant the cool-down ends. The first response of
/// any status resets the latch; a proxy-hop failure while it is tripped, open
/// or half-open, re-opens a full cool-down. A probe that ends with neither (a
/// header timeout is neither) hands the slot back, and the next new follow
/// probes instead.
///
/// Two decisions differ from the reference implementations and are deliberate:
///
/// - **A cool-down, not a process-lifetime latch.** The client library latches
///   a failed proxy for the life of the process because it then falls back to
///   the origin: a latched proxy only means "go direct", which is always
///   correct, if slower. ovstorage fails closed instead — a configured content
///   cache is the operator's explicit read policy, and a silent fallback would
///   hide a broken cache behind working reads — so a permanent latch would turn
///   an nginx restart or a network blip into a read outage that only a process
///   restart could clear. The cool-down bounds the fail-fast period and the
///   probe after it heals the latch automatically. storage-core, the other
///   reference, has no latch at all and pays the full budget on every read.
/// - **Gated at the start of a follow, not per attempt.** An in-flight follow
///   keeps its whole retry budget (the many-attempts convergence upstream
///   arrived at under UCC), and its first success resets the latch like the
///   probe's would; only *new* work started while the latch is tripped is
///   refused. Cutting an in-flight loop when the latch trips would halve the
///   budget precisely in the flap case (a proxy restart) the budget exists to
///   ride through.
struct DeadProxyLatch {
    policy: DeadProxyPolicy,
    state: Mutex<DeadProxyState>,
}

/// Tunables of a [`DeadProxyLatch`]; production uses [`Self::DEFAULT`], tests
/// shrink the durations.
#[derive(Clone, Copy, Debug)]
struct DeadProxyPolicy {
    threshold: u32,
    window: Duration,
    cooldown: Duration,
}

impl DeadProxyPolicy {
    const DEFAULT: Self = Self {
        threshold: DEAD_PROXY_FAILURE_THRESHOLD,
        window: DEAD_PROXY_FAILURE_WINDOW,
        cooldown: DEAD_PROXY_COOLDOWN,
    };
}

#[derive(Default)]
struct DeadProxyState {
    /// Proxy-hop failures since the last success. While the latch is closed,
    /// a failure outside the window of the previous one starts the count
    /// over; once it has tripped, the count runs until a success, so it
    /// reports the whole outage.
    consecutive_failures: u32,
    last_failure: Option<Instant>,
    /// While `Some(until)` and `now < until`, new follows are refused. Stays
    /// `Some` past `until` (the half-open state) until a success clears it, so
    /// a failing probe re-arms the cool-down at once instead of needing a
    /// fresh run of `threshold` failures.
    open_until: Option<Instant>,
    /// The id of the half-open probe in flight. Cleared by any verdict, or by
    /// the drop of that probe's [`ProbeSlot`].
    probe: Option<u64>,
    /// The id the next probe takes. Never reset, so a slot left over from an
    /// earlier half-open period cannot release a later probe's claim.
    next_probe: u64,
}

impl DeadProxyLatch {
    fn new(policy: DeadProxyPolicy) -> Self {
        Self {
            policy,
            state: Mutex::new(DeadProxyState::default()),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, DeadProxyState> {
        // Plain fields: a poisoned lock cannot leave them inconsistent, so
        // recover rather than fail every later read.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Admit a new cache-routed follow: `Ok(None)` while the latch is closed,
    /// `Ok(Some(slot))` for the one follow that probes the proxy once the
    /// cool-down has ended, and otherwise the `Transient` error the follow
    /// must fail with, while the cool-down runs or another follow probes.
    fn admit(self: &Arc<Self>, proxy: &Url) -> Result<Option<ProbeSlot>> {
        let now = Instant::now();
        let mut state = self.lock();
        let Some(until) = state.open_until else {
            return Ok(None);
        };
        let wait = if now < until {
            format!("for another {}s", (until - now).as_secs().max(1))
        } else if state.probe.is_some() {
            "until the read probing it gets an answer".to_string()
        } else {
            let id = state.next_probe;
            state.next_probe = id.wrapping_add(1);
            state.probe = Some(id);
            return Ok(Some(ProbeSlot {
                latch: Arc::clone(self),
                id,
            }));
        };
        Err(Error::new(
            ErrorCode::Transient,
            format!(
                "content cache proxy {proxy} is unreachable ({} consecutive connection \
                 failures); failing fast {wait}",
                state.consecutive_failures
            ),
        ))
    }

    /// Count one failure of the proxy hop; trips the latch at the threshold.
    /// Once it has tripped, open or half-open, any failure re-opens a full
    /// cool-down and ends the probe, whatever the count.
    fn record_failure(&self, proxy: &Url) {
        let now = Instant::now();
        let tripped = {
            let mut state = self.lock();
            // The window only decides whether a closed latch's failures
            // belong to one outage. An open latch is already in one, and a
            // gap between failures there is the cool-down, not a recovery:
            // restarting the count would make the refusal understate it.
            if state.open_until.is_none()
                && state
                    .last_failure
                    .is_some_and(|last| now.duration_since(last) > self.policy.window)
            {
                state.consecutive_failures = 0;
            }
            state.consecutive_failures = state.consecutive_failures.saturating_add(1);
            state.last_failure = Some(now);
            if state.open_until.is_none() && state.consecutive_failures < self.policy.threshold {
                None
            } else {
                let was_open = state.open_until.is_some_and(|until| now < until);
                state.open_until = Some(now + self.policy.cooldown);
                state.probe = None;
                (!was_open).then_some(state.consecutive_failures)
            }
        };
        if let Some(failures) = tripped {
            tracing::warn!(
                content_cache.proxy = %proxy,
                content_cache.consecutive_failures = failures,
                content_cache.cooldown_secs = self.policy.cooldown.as_secs(),
                "content cache proxy unreachable; failing new reads fast until the cool-down ends"
            );
        }
    }

    /// A response of any status: the proxy is reachable. Clears the failure
    /// count and, if the latch had tripped, closes it.
    fn record_success(&self, proxy: &Url) {
        let was_tripped = {
            let mut state = self.lock();
            let was_tripped = state.open_until.is_some();
            let next_probe = state.next_probe;
            *state = DeadProxyState {
                next_probe,
                ..DeadProxyState::default()
            };
            was_tripped
        };
        if was_tripped {
            tracing::info!(
                content_cache.proxy = %proxy,
                "content cache proxy reachable again; dead-proxy latch reset"
            );
        }
    }

    /// Hand probe `id`'s slot back after its follow ended without a verdict.
    /// A verdict has already cleared it, and a later probe's claim is not
    /// this slot's to clear.
    fn release_probe(&self, id: u64) {
        let mut state = self.lock();
        if state.probe == Some(id) {
            state.probe = None;
        }
    }
}

/// The half-open probe slot of a [`DeadProxyLatch`], held by the one follow
/// admitted to try the proxy after a cool-down. The probe's verdict, a
/// response or a failure with none, frees the slot as it closes or re-opens
/// the latch. A follow that ends with neither, because it was cancelled or
/// failed before the proxy answered either way, drops the slot and so hands it
/// back: the latch cannot wedge half-open.
struct ProbeSlot {
    latch: Arc<DeadProxyLatch>,
    id: u64,
}

impl Drop for ProbeSlot {
    fn drop(&mut self) {
        self.latch.release_probe(self.id);
    }
}

/// A follow's admission past the dead-proxy latch, re-checked before every
/// attempt of its retry loop. Each attempt is routed by the redirect then in
/// force (see [`send_streaming_request`]), and a redirect re-minted on expiry
/// or a `403` can carry its grant differently, which moves the follow between
/// the direct and cache routes. A move onto the cache route is admitted as a
/// new follow would be: refused while the latch is open, and holding the
/// probe slot when it is the half-open probe. Once admitted, the follow keeps
/// its budget like any in-flight follow. A move to the direct route hands any
/// probe slot back, since the follow can no longer give the latch a verdict.
///
/// Clones share one admission: the attempts of a loop run one at a time.
#[derive(Clone, Default)]
struct RouteAdmission {
    /// `None` while the redirect in force goes direct; `Some` once admitted
    /// to the cache route, holding the probe slot if this follow is the probe.
    cache: Arc<Mutex<Option<Option<ProbeSlot>>>>,
}

impl RouteAdmission {
    /// Admit a new follow of `redirect`, failing with the latch's refusal.
    fn new(transport: &RedirectTransport, redirect: &ReadRedirect) -> Result<Self> {
        let admission = Self {
            cache: Arc::default(),
        };
        admission.recheck(transport, redirect)?;
        Ok(admission)
    }

    /// Bring the admission in line with the route `redirect` takes, failing
    /// with the latch's refusal when it newly takes the cache route.
    fn recheck(&self, transport: &RedirectTransport, redirect: &ReadRedirect) -> Result<()> {
        let mut cache = self
            .cache
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if transport.read_cache_route(redirect).is_none() {
            *cache = None;
        } else if cache.is_none() {
            *cache = Some(transport.ensure_route_open(redirect)?);
        }
        Ok(())
    }
}

/// Render a `ByteRange` as an HTTP `Range:` header value.
/// `bytes=N-M` for a closed range; `bytes=N-` (open-ended) when
/// `end_inclusive` is `None`. Both forms are RFC 7233 compliant.
pub(crate) fn format_range_header(range: &ByteRange) -> String {
    match range.end_inclusive {
        Some(end) => format!("bytes={}-{}", range.start, end),
        None => format!("bytes={}-", range.start),
    }
}

/// Reject an inverted range (`end_inclusive < start`) — both
/// buffered and streaming slice paths need this guard before they
/// compute byte indices, otherwise the slice would panic the worker
/// thread.
pub(crate) fn validate_range(range: &ByteRange) -> Result<()> {
    if let Some(end) = range.end_inclusive
        && end < range.start
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "range end_inclusive {} is less than start {}",
                end, range.start,
            ),
        ));
    }
    Ok(())
}

/// Slice a 200-OK full body down to the requested range. The redirect
/// followers and the http read paths use it when the origin returned the
/// whole object instead of `206 Partial Content` — e.g. `bytes=0-1000`
/// against a 100-byte object is a legitimate 200 + full-body response.
///
/// Wrap a `ReadStream` so it yields only the bytes in `range`. Used
/// when the origin responded 200-with-full-body to a Range request:
/// the network already streams the full object, but we drop bytes
/// outside the slice before they reach the caller. The wrapper stops
/// pulling from the underlying stream as soon as the slice is
/// satisfied — dropping the stream cancels the network transfer.
pub(crate) fn range_filter_stream(
    inner: ovstorage_plugin::ReadStream,
    range: ByteRange,
) -> ovstorage_plugin::ReadStream {
    let start = range.start;
    let end_exclusive = range
        .end_inclusive
        .map(|e| e.saturating_add(1))
        .unwrap_or(u64::MAX);
    // INVARIANT: callers (the redirect followers and the http read
    // paths) call `validate_range` before getting here, so
    // `end_exclusive >= start`. The slice indices below depend on
    // that — we add a debug_assert at the slice site as a belt.

    // State: `Some((stream, consumed))` while live, `None` after a
    // terminal frame (Err or stream end past `end_exclusive`).
    let state = Some((inner, 0u64));
    let stream = futures::stream::unfold(state, move |state| async move {
        let (mut inner, mut consumed) = state?;
        loop {
            if consumed >= end_exclusive {
                return None;
            }
            use futures::StreamExt;
            match inner.next().await {
                None => {
                    // End of upstream. If `start > consumed`, the
                    // caller's range starts past EOF — match the
                    // buffered path's behavior and surface an error
                    // rather than silently yielding an empty stream.
                    if start > consumed {
                        return Some((
                            Err(Error::new(
                                ErrorCode::InvalidArgument,
                                format!(
                                    "range start {start} beyond response body length {consumed}",
                                ),
                            )),
                            None,
                        ));
                    }
                    return None;
                }
                Some(Err(err)) => return Some((Err(err), None)),
                Some(Ok(chunk)) => {
                    let chunk_len = chunk.len() as u64;
                    let chunk_start = consumed;
                    let chunk_end = consumed + chunk_len;
                    consumed = chunk_end;
                    // Chunk lies entirely before the range start.
                    if chunk_end <= start {
                        continue;
                    }
                    let lo = if chunk_start < start {
                        (start - chunk_start) as usize
                    } else {
                        0
                    };
                    let hi = if chunk_end > end_exclusive {
                        (chunk_len - (chunk_end - end_exclusive)) as usize
                    } else {
                        chunk_len as usize
                    };
                    debug_assert!(
                        lo <= hi,
                        "lo={lo} hi={hi} chunk_len={chunk_len} start={start} end_exclusive={end_exclusive}: \
                         caller bypassed `validate_range`?",
                    );
                    let sliced = chunk.slice(lo..hi);
                    return Some((Ok(sliced), Some((inner, consumed))));
                }
            }
        }
    });
    Box::pin(stream)
}

/// Build the logical request, including the range and condition owned by the follower.
fn streaming_request(
    transport: &RedirectTransport,
    redirect: &ReadRedirect,
    range: Option<&ByteRange>,
    precondition: Option<&(HeaderName, HeaderValue)>,
) -> Result<reqwest::Request> {
    // `ensure_read_redirect_valid` parses and constrains this to GET/HEAD
    // before any request reaches this helper.
    let method = reqwest::Method::from_bytes(redirect.request.method.as_bytes())
        .expect("validated redirect method");
    let mut builder = transport.request(method, &redirect.request.url);
    for (name, value) in &redirect.request.headers {
        // The URL authority is the capability boundary. Never let a supplied
        // Host header select another virtual host behind an allowed proxy/IP;
        // reqwest derives the authoritative value from the validated URL.
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        // The follower owns these values when it is applying a caller range or
        // resuming a failed response. Replaying the redirect's originals and
        // then appending ours would put duplicate field lines on the wire
        // (`RequestBuilder::header` appends), turning Range into a multi-range
        // request and making the precondition ambiguous.
        if range.is_some() && name.eq_ignore_ascii_case("range") {
            continue;
        }
        if precondition.is_some_and(|(header, _)| name.eq_ignore_ascii_case(header.as_str())) {
            continue;
        }
        builder = builder.header(name, value);
    }
    if let Some(range) = range {
        builder = builder.header("Range", format_range_header(range));
    }
    if let Some((name, value)) = precondition {
        builder = builder.header(name, value);
    }
    builder.build().map_err(reqwest_transient_error)
}

async fn send_streaming_request(
    transport: &RedirectTransport,
    redirect: &ReadRedirect,
    range: Option<&ByteRange>,
    precondition: Option<&(HeaderName, HeaderValue)>,
    representation: Option<(&RedirectResource, u64, &PartGuard)>,
) -> Result<reqwest::Response> {
    let request = streaming_request(transport, redirect, range, precondition)?;
    if let Some((resource, generation, guard)) = representation
        && let Some(original) = &resource.representation
    {
        let cached = transport.routes_read_through_cache(redirect);
        let condition = precondition.map(|(name, _)| name);
        let matches = if original.generation == generation {
            original.matches_vary(request.headers(), cached)
        } else if guard.declared_etag.is_some() {
            // The producer binds its replacement grant to the bytes. The
            // follower still owns any Range and condition added to that grant.
            original.matches_range_selectors(request.headers(), condition)
        } else {
            let renew_bearer = resource.credential == RedirectCredential::Connection
                && redirect.scope.credential == RedirectCredential::Connection
                && resource.presign == Some(Presign::AzureBlob)
                && Presign::for_redirect(redirect) == Some(Presign::AzureBlob)
                && Presign::AzureBlob.owns_endpoint(request.url())
                && has_strong_wire_etag(guard);
            original.matches(request.headers(), cached, condition, renew_bearer)
        };
        if !matches {
            return Err(Error::new(
                ErrorCode::ObjectModified,
                UNPROVEN_REPRESENTATION,
            ));
        }
    }
    let header_authorized = read_redirect_authorizes_in_headers(redirect);
    let method = request.method().clone();
    // Taken before `send` rewrites the request for the proxy hop, so the
    // response event can name the origin.
    let origin = request.url().clone();
    let response = transport
        .send(request, RequestClass::Data, header_authorized)
        .await?;
    transport.observe_response(
        &response,
        RequestClass::Data,
        header_authorized,
        &method,
        &origin,
    );
    Ok(response)
}

fn has_strong_wire_etag(guard: &PartGuard) -> bool {
    guard.repeat.as_ref().is_some_and(|(name, value)| {
        name.eq_ignore_ascii_case("etag")
            && value
                .to_str()
                .is_ok_and(|raw| normalize_wire_etag(raw).1 == EtagStrength::Strong)
    })
}

/// Whether a read redirect's grant may travel in its headers, the input to the
/// shared header-credential rule (`RequestClass::route_for`): such a payload
/// is fetched direct from the origin, never through the content cache.
///
/// A backend names its credential headers however it likes: Azure Entra sends
/// `Authorization`, and Nucleus sends `Authorization-Token`. The follower
/// cannot tell which names carry a credential, so it reuses the delegation
/// guard's inert-header allowlist, and any header outside it could be one.
/// The declared scope is not consulted. Azure declares a connection's own SAS
/// token `Connection` because it can span the account, yet it travels in the
/// URL, and the URL is part of the cache key.
///
/// URL userinfo counts too: reqwest turns it into `Authorization: Basic` when
/// it builds the request, so it is a header credential on the wire even
/// though the redirect names no such header.
fn read_redirect_authorizes_in_headers(redirect: &ReadRedirect) -> bool {
    let userinfo = Url::parse(&redirect.request.url)
        .is_ok_and(|url| !url.username().is_empty() || url.password().is_some());
    userinfo
        || effective_redirect_credential(RedirectCredential::None, &redirect.request.headers)
            != RedirectCredential::None
}

/// Re-acquire a fresh [`ReadRedirect`] from the backend — supplied by the
/// redirect-follower wrapper (which re-issues the original backend read) so
/// the follower can replace a presigned URL that has expired, or been
/// rejected as invalid, instead of replaying the stale one —
/// both before the response is established and across mid-stream resume
/// attempts.
pub type RedirectMint = std::sync::Arc<
    dyn Fn() -> futures::future::BoxFuture<'static, Result<ReadRedirect>> + Send + Sync,
>;

struct LiveRedirect {
    grant: tokio::sync::Mutex<LiveGrant>,
    generation: AtomicU64,
}

struct LiveGrant {
    redirect: ReadRedirect,
    renewal: Option<futures::future::BoxFuture<'static, Result<ReadRedirect>>>,
    minted_once: bool,
    /// When to replace the grant, ahead of its expiry.
    renew_after: SystemTime,
}

/// The least lead a grant is renewed with before it expires. Signed URLs carry
/// whole seconds, so an origin can refuse one up to a second before the
/// grant's `expires_at`, and the producer's and origin's clocks can differ.
const RENEWAL_LEAD_FLOOR: Duration = Duration::from_secs(2);

/// Renew a grant 5% of its lifetime before it expires, at least
/// [`RENEWAL_LEAD_FLOOR`] ahead, but never before half its lifetime has passed.
/// A read that sends requests throughout a grant's life, as a split read does,
/// then never sends one in the last moments the origin may already refuse.
fn renewal_due(redirect: &ReadRedirect, received: SystemTime) -> SystemTime {
    let expires = redirect.expires_at.min(redirect.scope.expires_at);
    let Ok(lifetime) = expires.duration_since(received) else {
        return expires;
    };
    expires - (lifetime / 20).max(RENEWAL_LEAD_FLOOR).min(lifetime / 2)
}

impl LiveGrant {
    async fn finish_renewal(&mut self) -> Result<()> {
        if let Some(renewal) = &mut self.renewal {
            // The read owns the future. If its current waiter is cancelled,
            // the next snapshot completes the same producer request.
            let renewed = renewal.await;
            self.renewal = None;
            self.redirect = renewed?;
            self.renew_after = renewal_due(&self.redirect, SystemTime::now());
        }
        Ok(())
    }
}

impl LiveRedirect {
    fn new(redirect: ReadRedirect) -> Self {
        let renew_after = renewal_due(&redirect, SystemTime::now());
        Self {
            grant: tokio::sync::Mutex::new(LiveGrant {
                redirect,
                renewal: None,
                minted_once: false,
                renew_after,
            }),
            generation: AtomicU64::new(0),
        }
    }

    /// The grant to send next, renewed first when it has expired or, with a
    /// mint, when it is due for renewal.
    async fn snapshot(&self, mint: Option<&RedirectMint>) -> Result<GrantSnapshot> {
        let mut grant = parallel::outside_probe_deadline(self.grant.lock()).await;
        grant.finish_renewal().await?;
        let now = SystemTime::now();
        let expired = grant.redirect.expires_at <= now || grant.redirect.scope.expires_at <= now;
        if expired || (mint.is_some() && grant.renew_after <= now) {
            let mint = mint.ok_or_else(|| {
                Error::new(
                    ErrorCode::RedirectExpired,
                    "redirect expired before it could be followed",
                )
            })?;
            match self.renew(&mut grant, mint).await {
                // A grant renewed for its age is a new grant. A 403 against it
                // is a new refusal, so it may re-mint once more.
                Ok(()) => grant.minted_once = false,
                // The current grant is still valid. Use it until it expires,
                // and ask the producer again only then.
                Err(_) if !expired => {
                    grant.renew_after = grant
                        .redirect
                        .expires_at
                        .min(grant.redirect.scope.expires_at);
                }
                Err(error) => return Err(error),
            }
        }
        ensure_read_redirect_valid(&grant.redirect)?;
        Ok(GrantSnapshot {
            redirect: grant.redirect.clone(),
            generation: self.generation.load(Ordering::Acquire),
            minted_once: grant.minted_once,
            renew_after: grant.renew_after,
        })
    }

    async fn renew(&self, grant: &mut LiveGrant, mint: &RedirectMint) -> Result<()> {
        // Invalidate queued snapshots before waiting on the backend. New
        // snapshots wait on the grant mutex until the replacement is ready.
        self.generation.fetch_add(1, Ordering::Release);
        grant.renewal = Some(mint());
        grant.finish_renewal().await
    }
}

/// One generation of a read's grant, as [`LiveRedirect::snapshot`] hands it out.
struct GrantSnapshot {
    redirect: ReadRedirect,
    generation: u64,
    minted_once: bool,
    renew_after: SystemTime,
}

impl GrantSnapshot {
    /// Whether a request still waiting to be sent must take a newer grant.
    fn stale(&self, state: &LiveRedirect, renews: bool) -> bool {
        let now = SystemTime::now();
        state.generation.load(Ordering::Acquire) != self.generation
            || self.redirect.expires_at <= now
            || self.redirect.scope.expires_at <= now
            || (renews && self.renew_after <= now)
    }
}

/// The logical HTTP resource that supplied the original response.
#[derive(Clone)]
struct RedirectResource {
    url: Url,
    credential: RedirectCredential,
    presign: Option<Presign>,
    representation: Option<RepresentationHeaders>,
}

impl RedirectResource {
    fn new(redirect: &ReadRedirect) -> Self {
        Self {
            url: redirect_resource_url(redirect),
            credential: redirect.scope.credential,
            presign: Presign::for_redirect(redirect),
            representation: None,
        }
    }

    fn matches(&self, url: &Url, redirect: &ReadRedirect) -> bool {
        if self.url == *url {
            return true;
        }
        if self.credential != RedirectCredential::Request
            || redirect.scope.credential != RedirectCredential::Request
        {
            return false;
        }
        // Custom endpoints need the same producer protocol on both grants.
        if let Some(format) = self.presign
            && Some(format) == Presign::for_redirect(redirect)
        {
            format.same_resource(&self.url, url)
        } else {
            same_http_resource(&self.url, url)
        }
    }
}

/// A renewed grant names a target the follower cannot prove is the original
/// resource. Nothing was sent with it.
const UNPROVEN_RENEWAL: &str = "redirect target changed without a strong declared identity";

/// A renewed or rerouted request would not select the original
/// representation. Nothing was sent with it.
const UNPROVEN_REPRESENTATION: &str =
    "redirected range does not identify the original HTTP representation";

/// Whether a part failed before sending anything because its grant or request
/// could not be proven to select the original bytes.
fn is_unproven_renewal(error: &Error) -> bool {
    error.code() == ErrorCode::ObjectModified
        && matches!(error.message(), UNPROVEN_RENEWAL | UNPROVEN_REPRESENTATION)
}

/// Effective request headers and the bounded set of selectors named by Vary.
#[derive(Clone)]
struct RepresentationHeaders {
    generation: u64,
    request: HeaderMap,
    vary: Option<HashSet<HeaderName>>,
    // A proxy can supply its own values for fields named by Vary.
    varied_route: Option<bool>,
}

impl RepresentationHeaders {
    fn capture(generation: u64, request: &HeaderMap, response: &HeaderMap, cached: bool) -> Self {
        Self {
            generation,
            request: request.clone(),
            vary: parallel::vary_fields(response),
            varied_route: response
                .contains_key(reqwest::header::VARY)
                .then_some(cached),
        }
    }

    fn values<'a>(
        headers: &'a HeaderMap,
        name: &HeaderName,
    ) -> impl Iterator<Item = &'a HeaderValue> {
        use reqwest::header::ACCEPT;
        // Both follower clients send Accept: */* by default. Host comes from
        // the URL authority, which the resource check already compares.
        static ACCEPT_ANY: HeaderValue = HeaderValue::from_static("*/*");
        let default = (name == ACCEPT && !headers.contains_key(name)).then_some(&ACCEPT_ANY);
        headers.get_all(name).iter().chain(default)
    }

    fn allows_parts(&self, precondition: Option<&(HeaderName, HeaderValue)>) -> bool {
        parallel::vary_allows_parts(self.vary.as_ref(), Some(&self.request), precondition)
    }

    fn matches_vary(&self, headers: &HeaderMap, cached: bool) -> bool {
        self.varied_route.is_none_or(|initial| initial == cached)
            && self.vary.as_ref().is_some_and(|vary| {
                vary.iter()
                    .all(|name| Self::values(headers, name).eq(Self::values(&self.request, name)))
            })
    }

    fn matches_range_selectors(&self, headers: &HeaderMap, condition: Option<&HeaderName>) -> bool {
        self.vary.as_ref().is_some_and(|vary| {
            std::iter::once(&reqwest::header::RANGE)
                .chain(condition)
                .all(|name| {
                    !vary.contains(name)
                        || Self::values(headers, name).eq(Self::values(&self.request, name))
                })
        })
    }

    fn matches(
        &self,
        headers: &HeaderMap,
        cached: bool,
        precondition: Option<&HeaderName>,
        renew_bearer: bool,
    ) -> bool {
        self.matches_vary(headers, cached)
            // Preserve implicit selectors too, including additions and removals.
            && self.request.keys().chain(headers.keys()).all(|name| {
                name == reqwest::header::RANGE
                    || Some(name) == precondition
                    || Self::values(headers, name).eq(Self::values(&self.request, name))
                    || (renew_bearer && name == reqwest::header::AUTHORIZATION
                        && has_single_bearer(&self.request) && has_single_bearer(headers))
            })
    }
}

fn has_single_bearer(headers: &HeaderMap) -> bool {
    let mut values = headers.get_all(reqwest::header::AUTHORIZATION).iter();
    let Some((scheme, token)) = values
        .next()
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split_once(' '))
    else {
        return false;
    };
    let token = token.trim_start_matches(' ').trim_end_matches('=');
    values.next().is_none()
        && scheme.eq_ignore_ascii_case("bearer")
        && !token.is_empty()
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/".contains(&b))
}

fn redirect_resource_url(redirect: &ReadRedirect) -> Url {
    let mut url = Url::parse(&redirect.request.url).expect("validated redirect URL");
    url.set_fragment(None);
    url
}

/// Send a snapshot of the admitted redirect. Concurrent rejections of one
/// generation share its replacement, including when expiry triggered the mint.
/// A part moving to the cache signals its consumer and returns `Cancelled`.
async fn send_live_redirect(
    transport: &RedirectTransport,
    state: &LiveRedirect,
    mint: Option<&RedirectMint>,
    admission: &RouteAdmission,
    range: Option<&ByteRange>,
    guard: Option<(&PartGuard, &RedirectResource)>,
    switch_to_cache: Option<&CancellationToken>,
) -> std::result::Result<(reqwest::Response, u64), retry::RetryStep<reqwest::Response>> {
    let precondition = guard.and_then(|(guard, _)| guard.precondition.as_ref());
    loop {
        let snapshot = state
            .snapshot(mint)
            .await
            .map_err(retry::RetryStep::Failed)?;
        let (redirect, generation) = (&snapshot.redirect, snapshot.generation);
        let url = redirect_resource_url(redirect);
        if let Some((guard, original)) = guard {
            if let Some(expected) = &guard.declared_etag {
                if redirect.response_parsing.etag_strength != EtagStrength::Strong
                    || redirect.response_parsing.declared_etag.as_ref() != Some(expected)
                {
                    return Err(retry::RetryStep::Failed(Error::new(
                        ErrorCode::ObjectModified,
                        "redirect does not declare the original strong etag",
                    )));
                }
            } else if !original.matches(&url, redirect) {
                // A wire ETag identifies a version of the resource that issued
                // it, so it cannot tie a new URL to the original object: two
                // URLs can serve the same tag for different bytes.
                return Err(retry::RetryStep::Failed(Error::new(
                    ErrorCode::ObjectModified,
                    UNPROVEN_RENEWAL,
                )));
            }
        }
        let permit = if let Some(switch_to_cache) = switch_to_cache {
            if transport.routes_read_through_cache(redirect) {
                // The consumer drops all part tasks and resumes the remaining span once.
                switch_to_cache.cancel();
                return Err(retry::RetryStep::Failed(Error::new(
                    ErrorCode::Cancelled,
                    "redirected range switched to the content cache",
                )));
            }
            let permit = transport
                .parallel()
                .acquire_for(&url)
                .await
                .map_err(retry::RetryStep::Failed)?;
            // A part queued for a slot must use the latest grant, renewed if it
            // became due while the part waited. Ordinary snapshot readers can
            // proceed while this generation is current.
            if snapshot.stale(state, mint.is_some()) {
                continue;
            }
            Some(permit)
        } else {
            None
        };
        admission
            .recheck(transport, redirect)
            .map_err(retry::RetryStep::Failed)?;
        let representation = guard.map(|(guard, original)| (original, generation, guard));
        let send = send_streaming_request(transport, redirect, range, precondition, representation);
        // The client has no timeout of its own. A part that holds its slot
        // and gets no headers gives the slot back and is retried.
        let sent = if permit.is_some() {
            parallel::part_response_headers(send).await
        } else {
            send.await
        };
        let mut response = sent.map_err(|error| {
            if error.code() == ErrorCode::Transient {
                retry::RetryStep::RetryAfter(error, None)
            } else {
                retry::RetryStep::Failed(error)
            }
        })?;
        if let Some(permit) = permit {
            response.extensions_mut().insert(Arc::new(permit));
        }
        if response.status() != reqwest::StatusCode::FORBIDDEN {
            return Ok((response, generation));
        }
        let Some(mint) = mint.filter(|_| !snapshot.minted_once) else {
            if state.generation.load(Ordering::Acquire) == generation {
                return Ok((response, generation));
            }
            continue;
        };
        // Discarding the rejected body releases its origin slot before
        // waiting for a replacement grant from the producer.
        drop(response);
        let mut live = parallel::outside_probe_deadline(state.grant.lock()).await;
        if generation == state.generation.load(Ordering::Acquire) && !live.minted_once {
            live.minted_once = true;
            state
                .renew(&mut live, mint)
                .await
                .map_err(retry::RetryStep::Failed)?;
        }
    }
}

/// A streamed redirect result whose identity prefers a non-empty declared
/// etag and its declared strength. A Strong declaration can also guard resume.
pub struct StreamedReadRedirect {
    pub stream: ovstorage_plugin::ReadStream,
    pub info: ObjectInfo,
    /// The response's headers-phase `Content-Length` (or the file size for a
    /// `file://` redirect), captured before any body byte is consumed. `None`
    /// when the origin reports no length (chunked / unknown). This is the raw
    /// wire length the `RedirectFollowerWrapper` size-gates on, distinct from
    /// `info.size` (which defaults to 0 when the backend's `size_header` isn't
    /// configured).
    pub content_length: Option<u64>,
    /// The redirect actually in force after the header phase — i.e. the one
    /// re-minted on expiry or 403-rejection, or the original if neither fired.
    /// A size-gate that declines to follow may surface this only when it carries
    /// no ambient credential header; otherwise the host fails closed.
    pub effective_redirect: ReadRedirect,
}

/// The read-redirect follower: pulls bytes from
/// `reqwest::Response::bytes_stream()` without materializing the body.
///
/// Transient-HTTP retry (the route's `RetryConfig`, honoring `Retry-After`)
/// applies until response headers arrive. An idempotent response that fails
/// mid-body resumes from the delivered high-water mark using the configured
/// wire validator (HTTP ETag by default), then a declared Strong etag, then
/// Last-Modified if it precedes Date by at least 60 seconds. Without one of
/// these guards the failure surfaces on the stream.
/// Redirect freshness is checked before each header or resume attempt.
/// Before exposing the stream, `if_match` is compared against a strong wire
/// ETag unless the producer explicitly declares Weak to opt out of pin
/// comparison, or against a custom validator declared Strong by the producer.
/// Declared Strong custom validators must be present and non-empty.
/// A non-empty declared etag takes precedence for result identity and pin
/// comparison, with its declared strength.
///
/// Uses the process-wide direct transport, never a content cache. That
/// transport splits reads with the default part size and per-origin limit,
/// shared by every caller in the process.
/// [`follow_read_redirect_streaming_with_transport`] takes a transport, such as
/// one from [`RedirectTransport::with_parallel_reads`], to choose them.
pub async fn follow_read_redirect_streaming(
    address: Url,
    redirect: &ReadRedirect,
    if_match: Option<&str>,
    range: Option<&ByteRange>,
    retry_cfg: &ovstorage_retry::RetryConfig,
    mint: Option<RedirectMint>,
) -> Result<StreamedReadRedirect> {
    follow_read_redirect_streaming_with_transport(
        RedirectTransport::shared_direct(),
        address,
        redirect,
        if_match,
        range,
        retry_cfg,
        mint,
    )
    .await
}

/// [`follow_read_redirect_streaming`] over `transport`: the header phase and
/// every mid-stream resume take its data route, the content cache when it has
/// one. Pin comparison follows [`follow_read_redirect_streaming`], including
/// the explicit Weak opt-out for a standard ETag.
///
/// On first poll, an idempotent direct read can split a known span longer than
/// one configured part. The initial response supplies the prefix. Later ranges
/// require a Strong custom header, a non-weak ETag, a declared Strong etag, or
/// a strong Last-Modified. They share the read's live redirect, so a re-mint
/// serves every part. Checksums cover the reassembled stream. Cache-routed
/// reads and full responses that need client-side range slicing stay on one stream.
pub async fn follow_read_redirect_streaming_with_transport(
    transport: &RedirectTransport,
    address: Url,
    redirect: &ReadRedirect,
    if_match: Option<&str>,
    range: Option<&ByteRange>,
    retry_cfg: &ovstorage_retry::RetryConfig,
    mint: Option<RedirectMint>,
) -> Result<StreamedReadRedirect> {
    if let Some(r) = range {
        validate_range(r)?;
    }
    // The same grant serves header attempts, resumed reads and parallel parts.
    let shared_redirect = Arc::new(LiveRedirect::new(redirect.clone()));
    let current = shared_redirect.snapshot(mint.as_ref()).await?.redirect;
    let url = url::Url::parse(&current.request.url).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect URL is invalid: {error}"),
        )
    })?;
    match url.scheme() {
        // The instance-metadata refusal already ran on this URL inside
        // `LiveRedirect::snapshot` (through `ensure_read_redirect_valid`), and runs
        // again on every redirect re-minted on expiry or 403, so nothing this
        // function dispatches can reach such a host.
        "http" | "https" => {}
        // Local-path redirects are the broker-test / air-gapped stand-in for
        // presigned URLs; serve them straight off disk, mirroring the buffered
        // executor's file arm (`execute_file_redirect`).
        "file" => {
            return follow_file_read_redirect_streaming(address, &current, &url, if_match, range)
                .await;
        }
        scheme => {
            return Err(Error::new(
                ErrorCode::Unsupported,
                format!("streaming redirect scheme '{scheme}' is not supported"),
            ));
        }
    }
    // A proxy the latch already knows to be dead is refused before the retry
    // loop starts, never part-way through an admitted follow: see
    // `DeadProxyLatch`. A header-authorized redirect is fetched direct, so a
    // dead proxy does not refuse it, until a re-mint moves it onto the cache
    // route (`RouteAdmission`). A probe slot is held through the header phase,
    // which gives the latch its verdict.
    let admission = RouteAdmission::new(transport, &current)?;
    let idempotent = http_method_is_idempotent(&current.request.method);
    let response = if idempotent {
        // Header-phase retry with re-minting: each attempt re-checks
        // freshness (an attempt that would fire past `expires_at` re-mints
        // first), and a rejection that reads as an invalid/expired
        // presign (403) is re-minted once and resent within the same
        // attempt, so a stale presign never costs the retry budget and a
        // second 403 surfaces with the origin's own classification.
        let attempts = retry_cfg.max_attempts.max(1);
        retry::with_http_retry_async(retry_cfg, |attempt| {
            let last_attempt = attempt + 1 >= attempts;
            let response = send_live_redirect(
                transport,
                &shared_redirect,
                mint.as_ref(),
                &admission,
                range,
                None,
                None,
            );
            async move {
                match response.await {
                    Ok((response, _)) if http_status_is_retryable(response.status().as_u16()) => {
                        let hint = response
                            .headers()
                            .get("retry-after")
                            .and_then(|value| value.to_str().ok())
                            .and_then(|value| value.trim().parse::<u64>().ok())
                            .map(std::time::Duration::from_secs);
                        retry::RetryStep::RetryAfter(
                            retryable_redirect_read_failure(response, "redirect", last_attempt)
                                .await,
                            hint,
                        )
                    }
                    Ok((response, _)) => retry::RetryStep::Done(response),
                    Err(step) => step,
                }
            }
        })
        .await?
    } else {
        send_streaming_request(transport, &current, range, None, None).await?
    };
    drop(admission);
    let status = response.status();
    if !status.is_success() {
        return Err(redirect_read_failure(response).await);
    }
    let captured_headers = response_headers(response.headers());
    // The redirect that actually produced this response (re-minted if the
    // header phase re-minted on expiry/403), captured before `shared_redirect`
    // moves into the resume engine — a size-gate decline surfaces this, not the
    // caller's possibly-stale original.
    let effective_redirect = shared_redirect.grant.lock().await.redirect.clone();
    let parsing = &effective_redirect.response_parsing;
    validate_redirect_read_pin(parsing, &captured_headers, if_match)?;
    let initial_content_range = if status.as_u16() == 206 {
        Some(validate_single_range_206(
            &response,
            range.map(|requested| requested.start).unwrap_or(0),
            range.and_then(|requested| requested.end_inclusive),
            "initial",
        )?)
    } else {
        None
    };
    // The raw wire length, captured from the response headers before the body
    // stream is opened, is the follower's size-gate input.
    let content_length = response.content_length();
    // Whether the origin honored Range with 206 or returned 200 with
    // the full body, we'll slice client-side below for the 200 case.
    let needs_client_side_range_filter = range.is_some() && status.as_u16() != 206;
    // Verifier travels into the streaming task without pinning the
    // response.
    let verifier =
        verifier_for_streaming_response(parsing, &captured_headers, status.as_u16(), range);
    // Size comes from Content-Length (or stays None for chunked).
    let info = redirect_info_from_result(
        address,
        parsing,
        &RedirectResult {
            status_code: status.as_u16(),
            captured_headers,
            captured_body: Vec::new(),
        },
        false,
    );
    let declared = parsing
        .declared_etag
        .as_deref()
        .filter(|value| parsing.etag_strength == EtagStrength::Strong && !value.is_empty());
    // Mid-stream resume: the raw body stream reissues the redirected
    // request with a `Range` starting at the next unread byte on transient
    // failure, guarded by the first response's validator so it never splices
    // bytes from two object versions.
    let initial_offset = if status.as_u16() == 206 {
        range.map(|r| r.start).unwrap_or(0)
    } else {
        0
    };
    let mut original = RedirectResource::new(&effective_redirect);
    if response.headers().contains_key(reqwest::header::VARY)
        || (declared.is_none() && mint.is_some())
    {
        let request = streaming_request(transport, &effective_redirect, range, None)?;
        original.representation = Some(RepresentationHeaders::capture(
            shared_redirect.generation.load(Ordering::Acquire),
            request.headers(),
            response.headers(),
            transport.routes_read_through_cache(&effective_redirect),
        ));
    }
    let span = match (initial_content_range, content_length) {
        (Some(parsed), _) => parsed.total.map(|total| (parsed.start, parsed.end, total)),
        (None, Some(total)) if status == reqwest::StatusCode::OK && total > 0 => {
            Some((0, total - 1, total))
        }
        _ => None,
    };
    let resume_context = |guard, original| {
        Arc::new(ResumeContext {
            transport: transport.clone(),
            redirect: shared_redirect,
            mint,
            retry_cfg: *retry_cfg,
            guard,
            original,
            requested_end: range.and_then(|r| r.end_inclusive),
            total: span.map(|(_, _, total)| total),
            idempotent,
        })
    };
    let initial_response_end = initial_content_range.map(|range| range.end);
    let stream = if idempotent
        && !needs_client_side_range_filter
        && let Some((start, end, total)) = span
        && parallel::should_split(transport.parallel().config(), end - start + 1)
        && !transport.routes_read_through_cache(&effective_redirect)
        && let Some(guard) = PartGuard::for_redirect_parts(response.headers(), parsing)
        && original
            .representation
            .as_ref()
            .is_none_or(|headers| headers.allows_parts(guard.precondition.as_ref()))
    {
        let resume = resume_context(Some(guard), original);
        let origin = response.url().clone();
        let switch_to_cache = CancellationToken::new();
        let (reserve, requests) = tokio::sync::oneshot::channel();
        let first = resumable_body_stream(
            response,
            initial_offset,
            initial_response_end,
            StreamingVerifier::Inactive,
            resume.clone(),
            Some(PrefixResume {
                end: start + (transport.parallel().config().part_bytes - 1),
                total,
                reserve,
                switch_to_cache: switch_to_cache.clone(),
            }),
        );
        let parts = parallel::parallel_read_stream_with_prefix_recovery(
            ParallelRead {
                first,
                span: ByteRange {
                    start,
                    end_inclusive: Some(end),
                },
                origin,
                sender: Arc::new(FollowerPartSender {
                    ctx: resume.clone(),
                    total,
                    switch_to_cache: switch_to_cache.clone(),
                }),
                limiter: transport.parallel().clone(),
                max_part_resumes: retry_cfg.max_attempts.max(1),
            },
            requests,
        );
        let stream = follow_part_route(parts, resume, switch_to_cache, start, end, total);
        verified_stream(stream, verifier)
    } else {
        // Combining partial responses needs a strong validator (RFC 9110
        // §15.3.7.3), so a single stream resumes under the same evidence the
        // split path requires. A weak, bare or malformed ETag, or a custom
        // header the producer did not declare Strong, cannot on its own
        // identify the bytes of a resumed suffix.
        let guard = PartGuard::for_redirect_parts(response.headers(), parsing);
        resumable_body_stream(
            response,
            initial_offset,
            initial_response_end,
            verifier,
            resume_context(guard, original),
            None,
        )
    };
    let stream = if needs_client_side_range_filter {
        // Origin returned 200 with the full body (or a 2xx other than
        // 206). Clip the stream to the requested range so the caller
        // gets exactly what they asked for. The wrapper stops pulling
        // from the underlying response once it has filled the slice,
        // which cancels the network transfer.
        range_filter_stream(stream, range.cloned().expect("range is_some checked above"))
    } else {
        stream
    };
    Ok(StreamedReadRedirect {
        stream,
        info,
        content_length,
        effective_redirect,
    })
}

/// The `file://` arm of [`follow_read_redirect_streaming`]: GET only (like
/// `execute_file_redirect`), served off disk chunk-by-chunk. A 200-style
/// full-object stream with client-side range slicing — `info` carries the
/// full object size, matching the buffered file arm's header-less result.
async fn follow_file_read_redirect_streaming(
    address: Url,
    redirect: &ReadRedirect,
    url: &url::Url,
    if_match: Option<&str>,
    range: Option<&ByteRange>,
) -> Result<StreamedReadRedirect> {
    use futures::StreamExt;
    if !redirect.request.method.eq_ignore_ascii_case("GET") {
        return Err(Error::new(
            ErrorCode::Unsupported,
            format!(
                "file redirect method '{}' is not supported",
                redirect.request.method
            ),
        ));
    }
    let path = url
        .to_file_path()
        .map_err(|_| Error::new(ErrorCode::InvalidArgument, "file redirect URL is invalid"))?;
    let file = tokio::fs::File::open(&path).await.map_err(io_error)?;
    let metadata = file.metadata().await.map_err(io_error)?;
    let len = metadata.len();
    // NOTE: this is the full object size, whereas the HTTP arm's size-gate input
    // (`response.content_length()`) is the range-sized 206 length. So a ranged
    // read that fits `follow_reads_max_bytes` follows over HTTP but declines over
    // `file://`. Only matters once a host sets the cap (broker); REST leaves
    // it unset. Reconcile the two arms' gate input if that asymmetry bites.
    let content_length = Some(len);
    let parsing = &redirect.response_parsing;
    let (etag, etag_strength) = match parsing
        .declared_etag
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        Some(declared) => {
            validate_redirect_read_pin(parsing, &[], if_match)?;
            (declared.to_string(), parsing.etag_strength)
        }
        // Match the file backend's canonical validator and Weak declaration:
        // size + mtime remains valid for preconditions but may alias a rewrite,
        // so it cannot prove byte identity for cache admission.
        None => (
            synthesize_file_etag(len, metadata.modified().ok()),
            EtagStrength::Weak,
        ),
    };
    let info = ObjectInfo {
        etag_strength,
        address,
        kind: ObjectKind::File,
        etag: Some(etag),
        version: None,
        size: Some(len),
        mtime: None,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    };
    let stream: ovstorage_plugin::ReadStream =
        Box::pin(tokio_util::io::ReaderStream::new(file).map(|chunk| chunk.map_err(io_error)));
    let stream = match range {
        Some(range) => range_filter_stream(stream, range.clone()),
        None => stream,
    };
    Ok(StreamedReadRedirect {
        stream,
        info,
        content_length,
        // A `file://` redirect is served after the expiry re-mint (`&current`),
        // so it is already the effective redirect.
        effective_redirect: redirect.clone(),
    })
}

/// State shared by the guarded range requests for one redirected read.
#[derive(Clone)]
struct ResumeContext {
    transport: RedirectTransport,
    /// A 403 re-mints the grant once, a budget the header phase and every
    /// range request share. A 403 for the replacement surfaces the origin's
    /// refusal. Renewing an aging grant is separate and restores the budget.
    redirect: Arc<LiveRedirect>,
    mint: Option<RedirectMint>,
    retry_cfg: retry::RetryConfig,
    /// Evidence from the initial response or redirect that pins subsequent
    /// ranges to the same version. A read without a guard cannot resume.
    guard: Option<PartGuard>,
    /// The logical target that supplied the first bytes, before any cache rewrite.
    /// Wire validators are scoped to this resource, including its query selectors.
    original: RedirectResource,
    requested_end: Option<u64>,
    /// The object length the initial response reported, when it reported one.
    /// Every resumed response must report the same length.
    total: Option<u64>,
    idempotent: bool,
}

/// A failed prefix reserves one slot to recover up to its part boundary.
struct PrefixResume {
    end: u64,
    total: u64,
    reserve: tokio::sync::oneshot::Sender<parallel::PrefixRecoveryRequest>,
    switch_to_cache: CancellationToken,
}

struct FollowerPartSender {
    ctx: Arc<ResumeContext>,
    total: u64,
    switch_to_cache: CancellationToken,
}

impl PartSender for FollowerPartSender {
    fn retries_send_errors(&self) -> bool {
        true
    }

    fn manages_origin_permits(&self) -> bool {
        true
    }

    fn send_part(
        &self,
        range: ByteRange,
        is_probe: bool,
    ) -> futures::future::BoxFuture<'static, Result<PartAnswer>> {
        let ctx = self.ctx.clone();
        let total = self.total;
        let switch_to_cache = self.switch_to_cache.clone();
        Box::pin(async move {
            let response = match send_range(&ctx, &range, Some(&switch_to_cache), is_probe).await {
                Ok(response) => response,
                // The original response is one consistent read of one
                // version. During discovery it finishes the read when a
                // renewed grant cannot be proven to name the same bytes.
                Err(error) if is_probe && is_unproven_renewal(&error) => {
                    return Ok(PartAnswer::Declined);
                }
                Err(error) => return Err(error),
            };
            let guard = ctx.guard.as_ref().expect("split reads have a guard");
            PartAnswer::from_response(response, &range, total, guard, is_probe)
        })
    }
}

/// A re-mint can move a directly fetched object onto the content cache. Close
/// the parallel window and read the remaining bytes in one guarded transfer.
fn follow_part_route(
    parts: ReadStream,
    ctx: Arc<ResumeContext>,
    switch_to_cache: CancellationToken,
    offset: u64,
    end: u64,
    total: u64,
) -> ReadStream {
    parallel::follow_part_route(
        parts,
        switch_to_cache,
        offset,
        end,
        move |range| async move {
            let response = ranged_response(&ctx, &range, None).await?;
            let partial = response.status() == reqwest::StatusCode::PARTIAL_CONTENT;
            if partial {
                parallel::validate_part_206(&response, &range, total)?;
            }
            let ctx = Arc::new(ResumeContext {
                requested_end: Some(end),
                ..(*ctx).clone()
            });
            let mut remaining = resumable_body_stream(
                response,
                if partial { range.start } else { 0 },
                partial.then_some(end),
                StreamingVerifier::Inactive,
                ctx,
                None,
            );
            if !partial {
                remaining = range_filter_stream(remaining, range);
            }
            Ok(remaining)
        },
    )
}

/// Accept a guarded full replay or a 206 aligned to the requested range.
async fn ranged_response(
    ctx: &ResumeContext,
    range: &ByteRange,
    switch_to_cache: Option<&CancellationToken>,
) -> Result<reqwest::Response> {
    let response = send_range(ctx, range, switch_to_cache, false).await?;
    // A resume needs the missing bytes even if the origin refuses this range.
    if response.status() == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
        return Err(redirect_read_failure(response).await);
    }
    ctx.guard
        .as_ref()
        .expect("resumed reads have a guard")
        .check_repeated(response.headers())?;
    let reported_total = match response.status() {
        reqwest::StatusCode::PARTIAL_CONTENT => {
            validate_single_range_206(&response, range.start, range.end_inclusive, "resume")?.total
        }
        reqwest::StatusCode::OK => response.content_length(),
        status => {
            return Err(Error::new(
                ErrorCode::Transient,
                format!("redirected resume returned HTTP {status}; expected 200 or 206"),
            ));
        }
    };
    // A validator that no response repeats, such as a producer's declared
    // etag, does not tie the resumed bytes to the original object's length.
    if let (Some(expected), Some(reported)) = (ctx.total, reported_total)
        && expected != reported
    {
        return Err(Error::new(
            ErrorCode::ObjectModified,
            format!(
                "redirected resume reports a {reported}-byte object; the read began on {expected} bytes"
            ),
        ));
    }
    Ok(response)
}

async fn send_range(
    ctx: &ResumeContext,
    range: &ByteRange,
    switch_to_cache: Option<&CancellationToken>,
    is_probe: bool,
) -> Result<reqwest::Response> {
    let guard = ctx.guard.as_ref().ok_or_else(|| {
        Error::new(
            ErrorCode::Transient,
            "redirected range requires a version guard",
        )
    })?;
    let admission = RouteAdmission::default();
    let attempts = ctx.retry_cfg.max_attempts.max(1);
    retry::with_http_retry_async(&ctx.retry_cfg, |attempt| {
        let last_attempt = attempt + 1 >= attempts;
        let response = send_live_redirect(
            &ctx.transport,
            &ctx.redirect,
            ctx.mint.as_ref(),
            &admission,
            Some(range),
            Some((guard, &ctx.original)),
            switch_to_cache,
        );
        async move {
            let response = match response.await {
                Ok((response, _)) => response,
                Err(step) => return step,
            };
            let status = response.status().as_u16();
            if PartAnswer::handles_status(response.status(), is_probe) {
                return retry::RetryStep::Done(response);
            }
            if status == 412 {
                // The object changed while the stream was mid-flight: a
                // resumed range would stitch bytes from two versions.
                return retry::RetryStep::Failed(Error::new(
                    ErrorCode::ObjectModified,
                    "object changed during a redirected read; refusing to resume across versions",
                ));
            }
            let retryable = http_status_is_retryable(status);
            if is_probe && (!retryable || last_attempt) {
                // The completed HTTP refusal declines the split after retry and re-mint.
                return retry::RetryStep::Done(response);
            }
            if retryable {
                let hint = parallel::retry_after(response.headers());
                return retry::RetryStep::RetryAfter(
                    retryable_redirect_read_failure(response, "resume", last_attempt).await,
                    hint,
                );
            }
            retry::RetryStep::Failed(redirect_read_failure(response).await)
        }
    })
    .await
}

/// Prove that a `206 Partial Content` response is one complete requested span.
/// Both the initial response and every resumed response map their wire bytes
/// onto object-absolute offsets, so accepting a shifted, short-satisfied,
/// multipart, malformed, or length-inconsistent response would silently splice
/// or truncate the caller's stream.
fn validate_single_range_206(
    response: &reqwest::Response,
    expected_start: u64,
    requested_end: Option<u64>,
    phase: &str,
) -> Result<ParsedContentRange> {
    let content_type = response
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok());
    if content_type.is_some_and(|value| {
        value
            .trim_start()
            .to_ascii_lowercase()
            .starts_with("multipart/byteranges")
    }) {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "{phase} response answered with a multipart/byteranges 206; \
                 cannot consume a multi-range response"
            ),
        ));
    }
    let parsed = response
        .headers()
        .get(reqwest::header::CONTENT_RANGE)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_content_range)
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                format!(
                    "{phase} 206 has a missing or malformed Content-Range; \
                     cannot verify byte alignment"
                ),
            )
        })?;
    if parsed.start != expected_start {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "{phase} 206 started at byte {}, expected {expected_start}",
                parsed.start
            ),
        ));
    }
    let expected_end = match (requested_end, parsed.total) {
        (Some(requested), Some(total)) => requested.min(total - 1),
        (Some(requested), None) => requested,
        (None, Some(total)) => total - 1,
        (None, None) => parsed.end,
    };
    if parsed.end != expected_end {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "{phase} 206 ended at byte {}, expected {expected_end}; \
                 refusing a partially satisfied range",
                parsed.end
            ),
        ));
    }
    let declared_span = parsed.end - parsed.start + 1;
    if response
        .content_length()
        .is_some_and(|length| length != declared_span)
    {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "{phase} 206 Content-Length disagrees with its {declared_span}-byte Content-Range"
            ),
        ));
    }
    Ok(parsed)
}

/// Drain the missing bytes of a bounded prefix in its own part task. Each
/// response owns its origin permit until its bytes are buffered or it fails.
async fn recover_split_prefix(
    ctx: Arc<ResumeContext>,
    mut start: u64,
    end: u64,
    total: u64,
    switch_to_cache: CancellationToken,
    mut resumes_left: u32,
) -> Result<(bytes::Bytes, u32)> {
    let len = end
        .checked_sub(start)
        .and_then(|distance| distance.checked_add(1))
        .ok_or_else(|| Error::new(ErrorCode::Internal, "invalid prefix recovery span"))?;
    let mut bytes = Vec::new();
    loop {
        let range = ByteRange {
            start,
            end_inclusive: Some(end),
        };
        let mut response = ranged_response(&ctx, &range, Some(&switch_to_cache)).await?;
        let partial = response.status() == reqwest::StatusCode::PARTIAL_CONTENT;
        let mut skip = if partial { 0 } else { start };
        if partial {
            parallel::validate_part_206(&response, &range, total)?;
        }
        loop {
            let chunk = match response.chunk().await {
                Ok(Some(chunk)) => chunk,
                Ok(None) | Err(_) if resumes_left > 0 => {
                    resumes_left -= 1;
                    break;
                }
                Ok(None) => {
                    return Err(Error::new(
                        ErrorCode::Transient,
                        "redirected response ended before the prefix boundary",
                    ));
                }
                Err(error) => return Err(reqwest_transient_error(error)),
            };
            let skipped = skip.min(chunk.len() as u64);
            skip -= skipped;
            let available = chunk.len() as u64 - skipped;
            if available == 0 {
                continue;
            }
            let remaining = len - bytes.len() as u64;
            if partial && available > remaining {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "redirected 206 body exceeded its declared Content-Range",
                ));
            }
            let keep = available.min(remaining);
            // Transport frames can be tiny views of larger allocations. Only
            // the copied prefix bytes stay live across frames and retries.
            if bytes.is_empty() {
                bytes = parallel::range_buffer(len)?;
            }
            bytes.extend_from_slice(&chunk[skipped as usize..(skipped + keep) as usize]);
            if keep == remaining {
                return Ok((bytes.into(), resumes_left));
            }
            start += keep;
        }
    }
}

/// A refused deferred probe resumes as one streamed GET. Queue its headers
/// alongside other parts, then release the slot before delivering the body.
async fn single_stream_suffix(
    ctx: Arc<ResumeContext>,
    range: ByteRange,
    switch_to_cache: CancellationToken,
) -> Result<reqwest::Response> {
    // Keep the header exchange running if the caller parks while it is queued.
    let task = tokio::spawn(async move {
        let mut response = ranged_response(&ctx, &range, Some(&switch_to_cache)).await?;
        response
            .extensions_mut()
            .remove::<Arc<parallel::PartPermit>>();
        Ok(response)
    });
    tokio_util::task::AbortOnDropHandle::new(task)
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("suffix request stopped: {error}"),
            )
        })?
}

/// The raw body stream with mid-stream resume. Distinguishes two
/// offsets so a resume can never re-emit or over-run delivered bytes:
///
/// - `response_cursor`: the object-absolute position of the next raw byte the
///   CURRENT response will produce. Reset per response (to the resume `from`
///   for a 206, to `0` when a resume is answered with a full body).
/// - `delivered_hwm`: a MONOTONIC high-water mark — one past the highest byte
///   already delivered to the caller. Every resume picks up from here (never
///   from the per-response cursor, which a full-body replay drags backwards),
///   and `skip_until` is never lowered below it, so an already-delivered
///   prefix is dropped exactly once under a single validator.
///
/// Delivery is bounded by the caller's requested range and the transfer extent
/// established by the initial response. The wire-integrity verifier continues
/// across responses; the already-delivered prefix of a full-body replay is
/// skipped without re-hashing.
fn resumable_body_stream(
    first: reqwest::Response,
    initial_offset: u64,
    initial_response_end: Option<u64>,
    verifier: StreamingVerifier,
    ctx: Arc<ResumeContext>,
    prefix_resume: Option<PrefixResume>,
) -> ovstorage_plugin::ReadStream {
    let stream = async_stream::stream! {
        let mut verifier = verifier;
        let mut prefix_resume = prefix_resume;
        let mut bounded_suffix = None;
        // Next raw byte position expected from the CURRENT response.
        let mut response_cursor = initial_offset;
        // A 206 body must contain exactly the inclusive span declared by its
        // validated Content-Range, even when it uses chunked transfer framing.
        let mut response_end_exclusive =
            initial_response_end.map(|end| end.saturating_add(1));
        // One past the highest byte delivered to the caller. Monotonic: every
        // resume picks up here, and `skip_until` is never lowered below it.
        let mut delivered_hwm = initial_offset;
        // Raw positions below this were already delivered to the caller —
        // a full-body-answered resume re-transmits them; drop without
        // re-hashing. Never lowered (kept `>=` a prior value), so a full-body
        // replay that itself fails partway cannot lower the skip target and
        // re-emit already-delivered bytes.
        let mut skip_until = initial_offset;
        // Exclusive upper bound on delivered object bytes, when the caller
        // requested a closed range. `saturating_add` keeps an `end` of
        // `u64::MAX` from wrapping to 0 (it stays effectively unbounded).
        let end_exclusive = ctx.requested_end.map(|end| end.saturating_add(1));
        // A replay must complete the transfer established by the first response,
        // even when its own HTTP framing ends cleanly at a different offset.
        let transfer_end = response_end_exclusive
            .or_else(|| first.content_length())
            .map(|end| end.min(end_exclusive.unwrap_or(u64::MAX)));
        let delivery_end = transfer_end.or(end_exclusive).unwrap_or(u64::MAX);
        // Budgets are PER PHASE by design — header-phase attempts and
        // mid-stream resume attempts are independent failure modes:
        // `resumes_left` grants up to `max_attempts` resumes for this
        // stream, and each `ranged_response` call below runs its own inner
        // `with_http_retry_async` loop over the same policy. Worst case is
        // therefore O(max_attempts²) origin hits for one pathologically
        // flaky read — bounded, but deliberately NOT one budget shared with
        // the header phase.
        let mut resumes_left = ctx.retry_cfg.max_attempts.max(1);
        let mut body = first;
        loop {
            let next = match body.chunk().await {
                // A chunked 206 can end cleanly short of its declared
                // Content-Range. Resume it as a broken transfer, including the
                // prefix recovery of a split read.
                Ok(None)
                    if response_end_exclusive
                        .is_some_and(|expected| response_cursor != expected) =>
                {
                    Err(Error::new(
                        ErrorCode::Transient,
                        "redirected 206 body ended before its declared Content-Range",
                    ))
                }
                next => next.map_err(reqwest_transient_error),
            };
            match next {
                Ok(Some(chunk)) => {
                    let mut chunk = chunk;
                    if response_end_exclusive.is_some_and(|expected| {
                        response_cursor.saturating_add(chunk.len() as u64) > expected
                    }) {
                        yield Err(Error::new(
                            ErrorCode::Internal,
                            "redirected 206 body exceeded its declared Content-Range",
                        ));
                        return;
                    }
                    // Drop the already-delivered prefix a full-body replay
                    // re-transmits.
                    if response_cursor < skip_until {
                        let to_skip =
                            (skip_until - response_cursor).min(chunk.len() as u64) as usize;
                        response_cursor += to_skip as u64;
                        chunk = chunk.slice(to_skip..);
                        if chunk.is_empty() {
                            continue;
                        }
                    }
                    let remaining = delivery_end.saturating_sub(response_cursor);
                    let reached_end = chunk.len() as u64 > remaining;
                    if reached_end {
                        chunk.truncate(remaining as usize);
                    }
                    if !chunk.is_empty() {
                        verifier.update(&chunk);
                        response_cursor += chunk.len() as u64;
                        delivered_hwm = delivered_hwm.max(response_cursor);
                        yield Ok(chunk);
                    }
                    if reached_end {
                        break;
                    }
                }
                Err(error) => {
                    drop(body);
                    if !ctx.idempotent || resumes_left == 0 {
                        yield Err(error);
                        return;
                    }
                    if ctx.guard.is_none() {
                        // Without a validator a resumed stream could
                        // splice bytes from a different object version —
                        // surface the failure instead.
                        yield Err(Error::new(
                            ErrorCode::Transient,
                            format!(
                                "redirected read failed mid-stream and cannot be \
                                 resumed safely (no response validator): {}",
                                error.message()
                            ),
                        ));
                        return;
                    }
                    resumes_left -= 1;
                    // Always resume from the delivered high-water mark, never
                    // from the per-response cursor.
                    if let Some(prefix) = prefix_resume.take() {
                        let (reply, verdict) = tokio::sync::oneshot::channel();
                        let _ = prefix.reserve.send(reply);
                        match verdict.await {
                            Ok(true) => {
                                let task = tokio::spawn(recover_split_prefix(
                                    ctx.clone(), delivered_hwm, prefix.end, prefix.total, prefix.switch_to_cache.clone(), resumes_left,
                                ));
                                let task = tokio_util::task::AbortOnDropHandle::new(task);
                                match task.await {
                                    Ok(Ok((bytes, budget))) => {
                                        resumes_left = budget;
                                        delivered_hwm += bytes.len() as u64;
                                        yield Ok(bytes);
                                        // A successful probe drops this stream at the boundary.
                                        // If the deferred probe declines, continue from there
                                        // under the original guard and remaining retry budget.
                                        bounded_suffix = Some((prefix.total, prefix.switch_to_cache));
                                    }
                                    Ok(Err(error)) => { yield Err(error); return; }
                                    Err(error) => {
                                        yield Err(Error::new(
                                            ErrorCode::Internal, format!("prefix recovery task stopped: {error}"),
                                        ));
                                        return;
                                    }
                                }
                            },
                            Ok(false) => {},
                            Err(_) => {
                                yield Err(Error::new(ErrorCode::Internal, "range probe ended before its header verdict"));
                                return;
                            }
                        }
                    }
                    let from = delivered_hwm;
                    let range = ByteRange {
                        start: from,
                        end_inclusive: bounded_suffix.as_ref().map_or(ctx.requested_end, |(total, _)| {
                            Some(ctx.requested_end.unwrap_or(u64::MAX).min(total - 1))
                        }),
                    };
                    let response = match &bounded_suffix {
                        Some((_, switch)) => {
                            single_stream_suffix(ctx.clone(), range.clone(), switch.clone()).await
                        }
                        None => ranged_response(&ctx, &range, None).await,
                    };
                    match response {
                        Ok(response) => {
                            // Never lower the skip target (guards against a
                            // full-body replay that fails partway through).
                            skip_until = skip_until.max(from);
                            if response.status().as_u16() == 206 {
                                if let Some((total, _)) = &bounded_suffix
                                    && let Err(error) = parallel::validate_part_206(&response, &range, *total)
                                {
                                    yield Err(error);
                                    return;
                                }
                                // `ranged_response` validated the 206 starts at
                                // `from`; the cursor maps its leading byte there.
                                response_cursor = from;
                                response_end_exclusive = response
                                    .headers()
                                    .get(reqwest::header::CONTENT_RANGE)
                                    .and_then(|value| value.to_str().ok())
                                    .and_then(parse_content_range)
                                    .map(|range| range.end.saturating_add(1));
                            } else {
                                // Origin ignored Range: full body from 0; the
                                // skip logic drops the delivered prefix.
                                response_cursor = 0;
                                response_end_exclusive = None;
                            }
                            body = response;
                        }
                        Err(resume_error) => {
                            yield Err(resume_error);
                            return;
                        }
                    }
                }
                Ok(None) => break,
            }
        }
        if response_cursor < skip_until || transfer_end.is_some_and(|end| delivered_hwm != end) {
            yield Err(Error::new(
                ErrorCode::Transient,
                "redirected replay ended at an unexpected offset",
            ));
        } else if let Err(error) = verifier.finalize() {
            yield Err(error);
        }
    };
    Box::pin(stream)
}

/// Build a verifier only when the bytes consumed by the raw response
/// stream are provably the whole object. Cloud checksum headers such as
/// GCS `x-goog-hash` describe the whole object even on a 206, so comparing
/// one selected range against them would manufacture a mismatch.
fn verifier_for_streaming_response(
    parsing: &ResponseParsing,
    headers: &[(String, String)],
    status: u16,
    requested_range: Option<&ByteRange>,
) -> StreamingVerifier {
    let whole_object = if status == 206 {
        header_value(headers, Some("content-range"))
            .and_then(parse_content_range)
            .is_some_and(|range| {
                range.start == 0
                    && range
                        .total
                        .is_some_and(|total| range.end.checked_add(1) == Some(total))
            })
    } else {
        // A closed range makes the resume stream stop at the requested
        // upper bound even when an origin answers 200 with a full body.
        // An open-ended range consumes the full raw response, so a
        // whole-object checksum can still be verified before slicing.
        requested_range.is_none_or(|range| range.end_inclusive.is_none())
    };
    if !whole_object {
        return StreamingVerifier::Inactive;
    }
    verifier_for_response(parsing, headers)
}

fn verifier_for_response(
    parsing: &ResponseParsing,
    headers: &[(String, String)],
) -> StreamingVerifier {
    let Some(header_name) = parsing.content_checksum_header.as_deref() else {
        return StreamingVerifier::Inactive;
    };
    let Some(algorithm) = parsing.content_checksum_algorithm.as_ref() else {
        return StreamingVerifier::Inactive;
    };
    // GCS `x-goog-hash` is a multi-value composite tagged
    // `crc32c=<b64>` / `md5=<b64>`; need a tag-aware extractor.
    let raw_owned: Option<String> = if header_name.eq_ignore_ascii_case("x-goog-hash") {
        extract_x_goog_hash(headers, algorithm.as_str())
    } else {
        header_value(headers, Some(header_name)).map(str::to_string)
    };
    let Some(raw) = raw_owned else {
        return StreamingVerifier::Inactive;
    };
    if is_s3_checksum_header(header_name)
        && !s3_checksum_covers_object(algorithm.as_str(), &raw, headers)
    {
        return StreamingVerifier::Inactive;
    }
    let expected = match algorithm.as_str() {
        "sha256" => parse_checksum_value(&raw, 32),
        "md5" => parse_short_checksum_value(&raw, 16),
        "crc32c" => parse_short_checksum_value(&raw, 4),
        _ => None,
    };
    match (algorithm.as_str(), expected) {
        ("sha256", Some(expected)) => StreamingVerifier::Sha256 {
            hasher: Default::default(),
            expected,
        },
        ("md5", Some(expected)) => StreamingVerifier::Md5 {
            hasher: Default::default(),
            expected,
        },
        ("crc32c", Some(expected)) => StreamingVerifier::Crc32c { state: 0, expected },
        _ => StreamingVerifier::Inactive,
    }
}

fn is_s3_checksum_header(name: &str) -> bool {
    const PREFIX: &str = "x-amz-checksum-";
    name.get(..PREFIX.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PREFIX))
}

fn s3_checksum_covers_object(algorithm: &str, raw: &str, headers: &[(String, String)]) -> bool {
    if header_value(headers, Some("x-amz-checksum-type"))
        .is_some_and(|kind| !kind.trim().eq_ignore_ascii_case("FULL_OBJECT"))
    {
        return false;
    }
    // S3 can append a part count even without the checksum-type header.
    let Some((digest, count)) = raw.trim().trim_matches('"').rsplit_once('-') else {
        return true;
    };
    let has_part_count = !count.is_empty()
        && count.bytes().all(|byte| byte.is_ascii_digit())
        && parse_s3_checksum(algorithm, digest, None).is_some();
    !has_part_count
}

/// Walk every `x-goog-hash` header (GCS sends one or many, comma-
/// separated or repeated) and return the first `<algorithm>=<value>`.
pub(crate) fn extract_x_goog_hash(headers: &[(String, String)], algorithm: &str) -> Option<String> {
    let values = headers.iter().filter_map(|(name, value)| {
        name.eq_ignore_ascii_case("x-goog-hash")
            .then_some(value.as_str())
    });
    goog_hash_value(values, algorithm).map(str::to_owned)
}

/// Base64-first variant; used for crc32c (4) and md5 (16) where wire
/// convention is base64 and hex-of-half-length would collide. SHA-256
/// stays hex-first (32 bytes → 64 hex vs. 44 base64, unambiguous).
pub(crate) fn parse_short_checksum_value(raw: &str, expected_len: usize) -> Option<Vec<u8>> {
    let trimmed = raw.trim().trim_matches('"');
    if let Some(bytes) = decode_base64(trimmed)
        && bytes.len() == expected_len
    {
        return Some(bytes);
    }
    if let Some(bytes) = decode_hex(trimmed)
        && bytes.len() == expected_len
    {
        return Some(bytes);
    }
    if trimmed.len() == expected_len {
        return Some(trimmed.as_bytes().to_vec());
    }
    None
}

/// Try hex, then base64 (standard + URL-safe), then raw bytes. First
/// decode whose length matches `expected_len` wins. None on no match;
/// callers degrade to pass-through.
pub(crate) fn parse_checksum_value(raw: &str, expected_len: usize) -> Option<Vec<u8>> {
    let trimmed = raw.trim().trim_matches('"');
    if let Some(bytes) = decode_hex(trimmed)
        && bytes.len() == expected_len
    {
        return Some(bytes);
    }
    if let Some(bytes) = decode_base64(trimmed)
        && bytes.len() == expected_len
    {
        return Some(bytes);
    }
    if trimmed.len() == expected_len {
        return Some(trimmed.as_bytes().to_vec());
    }
    None
}

fn decode_hex(input: &str) -> Option<Vec<u8>> {
    if !input.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(input.len() / 2);
    let bytes = input.as_bytes();
    for &[hi, lo] in bytes.as_chunks::<2>().0 {
        let hi = hex_nibble(hi)?;
        let lo = hex_nibble(lo)?;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Accepts both `+/` and `-_` alphabets; padding optional.
fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut buf: u32 = 0;
    let mut bits: u32 = 0;
    let mut out = Vec::with_capacity(input.len() * 3 / 4 + 1);
    for &b in input.as_bytes() {
        let v: u32 = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            b'\r' | b'\n' | b' ' | b'\t' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1u32 << bits) - 1;
        }
    }
    Some(out)
}

pub enum WriteBody {
    Buffered(Arc<Vec<u8>>),
    /// A seekable file (local spool or `Body::LocalFile`). Per-part seek+read
    /// keeps memory O(part), preserves arbitrary offsets, and allows per-part
    /// HTTP retry — unlike `Stream`, which is one-shot and contiguous-only.
    SeekableFile(std::path::PathBuf),
    Stream(BodyStream),
}

pub(crate) async fn write_body_from(body: Body) -> Result<WriteBody> {
    match body {
        Body::Bytes(bytes) => Ok(WriteBody::Buffered(Arc::new(bytes))),
        // Open as a stream rather than draining the file to a Vec: a
        // multi-GB upload would otherwise OOM the gateway when redirected.
        Body::LocalFile(p) => Ok(WriteBody::Stream(body_stream_from_file(&p)?)),
        Body::Stream(s) => Ok(WriteBody::Stream(s)),
    }
}

/// Uses the process-wide direct transport;
/// [`follow_write_redirects_with_transport`] takes the transport.
pub async fn follow_write_redirects(
    body: WriteBody,
    batch: &WriteRedirectBatch,
    retry_cfg: &ovstorage_retry::RetryConfig,
) -> Result<RedirectResultBatch> {
    follow_write_redirects_with_transport(
        RedirectTransport::shared_direct(),
        body,
        batch,
        retry_cfg,
    )
    .await
}

/// [`follow_write_redirects`] over `transport`. Writes always take its direct
/// client: a content cache never carries a write.
pub async fn follow_write_redirects_with_transport(
    transport: &RedirectTransport,
    body: WriteBody,
    batch: &WriteRedirectBatch,
    retry_cfg: &ovstorage_retry::RetryConfig,
) -> Result<RedirectResultBatch> {
    match body {
        WriteBody::Buffered(bytes) => {
            follow_buffered_write_redirects(transport, bytes.as_slice(), batch, retry_cfg).await
        }
        WriteBody::SeekableFile(path) => {
            follow_seekable_write_redirects(transport, &path, batch, retry_cfg).await
        }
        WriteBody::Stream(stream) => {
            follow_streaming_write_redirects(transport, stream, batch).await
        }
    }
}

enum ReplayableWriteBody {
    Buffered(Arc<Vec<u8>>),
    SeekableFile(std::path::PathBuf),
    Stream(Option<BodyStream>),
}

impl ReplayableWriteBody {
    fn next_round(&mut self) -> Result<WriteBody> {
        match self {
            Self::Buffered(bytes) => Ok(WriteBody::Buffered(Arc::clone(bytes))),
            Self::SeekableFile(path) => Ok(WriteBody::SeekableFile(path.clone())),
            Self::Stream(stream) => stream.take().map(WriteBody::Stream).ok_or_else(|| {
                Error::new(
                    ErrorCode::Unsupported,
                    "nested write redirects against a streaming body \
                     (the stream was consumed in the first redirect round)",
                )
            }),
        }
    }
}

impl From<WriteBody> for ReplayableWriteBody {
    fn from(value: WriteBody) -> Self {
        match value {
            WriteBody::Buffered(bytes) => Self::Buffered(bytes),
            WriteBody::SeekableFile(path) => Self::SeekableFile(path),
            WriteBody::Stream(stream) => Self::Stream(Some(stream)),
        }
    }
}

/// Drive a backend-issued write-redirect batch through HTTP execution and
/// `continue_write` rounds until it finishes.
///
/// Replayable bodies (`Buffered` and `SeekableFile`) are re-opened for every
/// round. A streaming body can drive only one round because it cannot be
/// rewound. If redirect execution fails after a retryable error, the backend
/// receives one best-effort empty-result continuation so it can abandon any
/// server-side state it allocated while minting the batch.
///
/// Uses the process-wide direct transport;
/// [`drive_write_redirects_with_transport`] takes the transport.
pub async fn drive_write_redirects(
    inner: LayerHandle,
    address: Url,
    extensions: Extensions,
    body: WriteBody,
    batch: WriteRedirectBatch,
    retry_cfg: &ovstorage_retry::RetryConfig,
    cancel: Option<CancellationToken>,
) -> Result<WriteResult> {
    drive_write_redirects_with_transport(
        RedirectTransport::shared_direct(),
        inner,
        address,
        extensions,
        body,
        batch,
        retry_cfg,
        cancel,
    )
    .await
}

/// [`drive_write_redirects`] over `transport`, shared by every round.
#[allow(clippy::too_many_arguments)] // Transport and cancellation are shared across all rounds.
pub async fn drive_write_redirects_with_transport(
    transport: &RedirectTransport,
    inner: LayerHandle,
    address: Url,
    extensions: Extensions,
    body: WriteBody,
    mut batch: WriteRedirectBatch,
    retry_cfg: &ovstorage_retry::RetryConfig,
    cancel: Option<CancellationToken>,
) -> Result<WriteResult> {
    let mut body = ReplayableWriteBody::from(body);
    loop {
        let redirect_body = body.next_round()?;
        let results = match follow_write_redirects_with_transport(
            transport,
            redirect_body,
            &batch,
            retry_cfg,
        )
        .await
        {
            Ok(results) => results,
            Err(error) => {
                if error.code().retryable() && !batch.redirects.is_empty() {
                    let cleanup_request = Request {
                        extensions: extensions.clone(),
                        input: ContinueWriteRequest {
                            address: address.clone(),
                            redirects: batch.clone(),
                            results: RedirectResultBatch {
                                results: Vec::new(),
                            },
                        },
                    };
                    let _ = inner.continue_write(cleanup_request, None).await;
                }
                return Err(error);
            }
        };
        let continue_request = Request {
            extensions: extensions.clone(),
            input: ContinueWriteRequest {
                address: address.clone(),
                redirects: batch,
                results,
            },
        };
        match inner
            .continue_write(continue_request, cancel.clone())
            .await?
        {
            WriteStep::Done(mut result) => {
                result.info.address = address.clone();
                return Ok(result);
            }
            WriteStep::Redirects(next_batch) => batch = next_batch,
        }
    }
}

async fn follow_buffered_write_redirects(
    transport: &RedirectTransport,
    body: &[u8],
    batch: &WriteRedirectBatch,
    retry_cfg: &retry::RetryConfig,
) -> Result<RedirectResultBatch> {
    let mut results = Vec::with_capacity(batch.redirects.len());
    for redirect in &batch.redirects {
        ensure_write_redirect_valid(redirect)?;
        let request_body = redirect_body_bytes(body, &redirect.body_source)?;
        // Buffered bodies are replayable; the inner helper short-
        // circuits non-idempotent verbs.
        let result = execute_redirect_request_with_retry(
            transport,
            &redirect.request,
            &request_body,
            redirect.result_capture.body_max_bytes,
            retry_cfg,
        )
        .await?;
        results.push(capture_redirect_result(result, &redirect.result_capture));
    }
    Ok(RedirectResultBatch { results })
}

/// Drive a seekable file body (local spool or `Body::LocalFile`) through a
/// write-redirect batch. Each `UserBytes` part is **streamed** from the file at
/// its declared offset (`bounded_file_stream`) rather than read whole into a
/// buffer, so peak memory is one chunk even when a single part covers the entire
/// multi-GiB body — while still supporting arbitrary offsets (seek) and per-part
/// HTTP retry (the stream is re-created, i.e. the file re-read, per attempt).
/// This matches the buffered-path semantics (offsets + retry) without the
/// buffered path's O(part) memory. `Empty`/`Inline` parts are tiny and already
/// in memory, so they take the buffered execute path.
async fn follow_seekable_write_redirects(
    transport: &RedirectTransport,
    path: &std::path::Path,
    batch: &WriteRedirectBatch,
    retry_cfg: &retry::RetryConfig,
) -> Result<RedirectResultBatch> {
    // The file length backs an upfront range check so a plugin-supplied range
    // that exceeds the body surfaces `InvalidArgument` directly, rather than as
    // a `Transient` buried in the streamed body (which would spuriously retry).
    let file_len = std::fs::metadata(path).map_err(io_error)?.len();
    let mut results = Vec::with_capacity(batch.redirects.len());
    for redirect in &batch.redirects {
        ensure_write_redirect_valid(redirect)?;
        let result = match &redirect.body_source {
            RedirectBodySource::Empty => {
                execute_redirect_request_with_retry(
                    transport,
                    &redirect.request,
                    &[],
                    redirect.result_capture.body_max_bytes,
                    retry_cfg,
                )
                .await?
            }
            RedirectBodySource::Inline(bytes) => {
                execute_redirect_request_with_retry(
                    transport,
                    &redirect.request,
                    bytes,
                    redirect.result_capture.body_max_bytes,
                    retry_cfg,
                )
                .await?
            }
            RedirectBodySource::UserBytes { offset, len } => {
                let end = offset.checked_add(*len).ok_or_else(|| {
                    Error::new(ErrorCode::InvalidArgument, "redirect body range overflows")
                })?;
                if end > file_len {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "redirect body range exceeds the write body",
                    ));
                }
                let path = path.to_path_buf();
                let (offset, len) = (*offset, *len);
                execute_streaming_request_with_retry(
                    transport,
                    &redirect.request,
                    len,
                    redirect.result_capture.body_max_bytes,
                    retry_cfg,
                    move || bounded_file_stream(&path, offset, len),
                )
                .await?
            }
        };
        results.push(capture_redirect_result(result, &redirect.result_capture));
    }
    Ok(RedirectResultBatch { results })
}

/// A [`BodyStream`] over exactly `len` bytes of `path` starting at `offset`,
/// yielded in 64 KiB chunks — O(chunk) memory regardless of `len`. Re-openable
/// per call, so a retry re-creates it from a fresh handle (the seekable body is
/// replayable). A file shorter than `offset + len` (e.g. truncated concurrently
/// after the caller's upfront check) surfaces `InvalidArgument`.
fn bounded_file_stream(path: &std::path::Path, offset: u64, len: u64) -> Result<BodyStream> {
    use std::io::{Read, Seek, SeekFrom};
    let mut file = std::fs::File::open(path).map_err(io_error)?;
    file.seek(SeekFrom::Start(offset)).map_err(io_error)?;
    let mut remaining = len;
    Ok(BodyStream::from_iter(std::iter::from_fn(move || {
        if remaining == 0 {
            return None;
        }
        let want = remaining.min(64 * 1024) as usize;
        let mut buf = vec![0u8; want];
        match file.read(&mut buf) {
            Ok(0) => Some(Err(Error::new(
                ErrorCode::InvalidArgument,
                "redirect body range exceeds the write body",
            ))),
            Ok(n) => {
                buf.truncate(n);
                remaining -= n as u64;
                Some(Ok(buf))
            }
            Err(err) => Some(Err(io_error(err))),
        }
    })))
}

/// Drive a `Body::Stream` through a write-redirect batch. UserBytes parts are
/// **streamed** (never buffered whole): each part is a bounded sub-stream of
/// exactly its declared `len` bytes, sent with an explicit `Content-Length`
/// (redirect targets such as S3 UploadPart reject chunked bodies). A chunk
/// that straddles a part boundary is split — the head finishes the current
/// part and the tail is carried into the next — so the plugin need not size
/// chunks to align with part boundaries. Parts must be contiguous and
/// ascending in offset (a stream cannot be rewound); a gap or rewind is a
/// plugin contract violation (`InvalidArgument`), and a stream that ends
/// before a part's `len` is a short body (`InvalidArgument`). Peak memory is
/// one chunk, regardless of declared part sizes.
async fn follow_streaming_write_redirects(
    transport: &RedirectTransport,
    stream: BodyStream,
    batch: &WriteRedirectBatch,
) -> Result<RedirectResultBatch> {
    if batch.redirects.is_empty() {
        return Ok(RedirectResultBatch {
            results: Vec::new(),
        });
    }

    if batch.redirects.len() == 1 {
        let redirect = &batch.redirects[0];
        ensure_write_redirect_valid(redirect)?;
        match &redirect.body_source {
            RedirectBodySource::Empty => {
                let result = execute_redirect_request(
                    transport,
                    &redirect.request,
                    &[],
                    redirect.result_capture.body_max_bytes,
                )
                .await?;
                return Ok(RedirectResultBatch {
                    results: vec![capture_redirect_result(result, &redirect.result_capture)],
                });
            }
            RedirectBodySource::Inline(bytes) => {
                let result = execute_redirect_request(
                    transport,
                    &redirect.request,
                    bytes,
                    redirect.result_capture.body_max_bytes,
                )
                .await?;
                return Ok(RedirectResultBatch {
                    results: vec![capture_redirect_result(result, &redirect.result_capture)],
                });
            }
            RedirectBodySource::UserBytes { offset, len } => {
                if *offset != 0 {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "single-redirect stream UserBytes must start at offset 0",
                    ));
                }
                let source = Arc::new(Mutex::new(CarrySource {
                    stream,
                    carry: bytes::Bytes::new(),
                    consumed: 0,
                    error: None,
                }));
                let bounded = carry_part_stream(Arc::clone(&source), *len);
                let result = match execute_streaming_request(
                    transport,
                    &redirect.request,
                    bounded,
                    Some(*len),
                    redirect.result_capture.body_max_bytes,
                )
                .await
                {
                    Ok(result) => result,
                    Err(error) => {
                        let stored = source
                            .lock()
                            .expect("carry source mutex poisoned")
                            .error
                            .take();
                        return Err(stored.unwrap_or(error));
                    }
                };
                drain_carry_source_to(Arc::clone(&source), *len).await?;
                ensure_carry_source_eof(
                    source,
                    "write body is longer than the single redirect length",
                )
                .await?;
                return Ok(RedirectResultBatch {
                    results: vec![capture_redirect_result(result, &redirect.result_capture)],
                });
            }
        }
    }

    // Multipart: stream each part as a bounded sub-stream drawn from one shared
    // source, splitting a straddling chunk and carrying the remainder to the
    // next part. Offsets must be contiguous and ascending — a stream can't be
    // rewound.
    let source = Arc::new(Mutex::new(CarrySource {
        stream,
        carry: bytes::Bytes::new(),
        consumed: 0,
        error: None,
    }));
    let mut cursor: u64 = 0;
    let mut saw_user_bytes = false;
    let mut results = Vec::with_capacity(batch.redirects.len());
    for redirect in &batch.redirects {
        ensure_write_redirect_valid(redirect)?;
        let result = match &redirect.body_source {
            RedirectBodySource::Empty => {
                execute_redirect_request(
                    transport,
                    &redirect.request,
                    &[],
                    redirect.result_capture.body_max_bytes,
                )
                .await?
            }
            RedirectBodySource::Inline(bytes) => {
                execute_redirect_request(
                    transport,
                    &redirect.request,
                    bytes,
                    redirect.result_capture.body_max_bytes,
                )
                .await?
            }
            RedirectBodySource::UserBytes { offset, len } => {
                saw_user_bytes = true;
                if *offset != cursor {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "multipart stream redirects must be in offset order \
                             (cursor={cursor}, redirect.offset={offset}); streams \
                             cannot be rewound"
                        ),
                    ));
                }
                let part = carry_part_stream(Arc::clone(&source), *len);
                let result = match execute_streaming_request(
                    transport,
                    &redirect.request,
                    part,
                    Some(*len),
                    redirect.result_capture.body_max_bytes,
                )
                .await
                {
                    Ok(result) => result,
                    Err(error) => {
                        // Prefer the sub-stream's own error (e.g. an
                        // `InvalidArgument` short body — a permanent contract
                        // violation) over the generic `Transient` the reqwest
                        // layer maps a mid-body stream failure to, so a retry
                        // isn't attempted against an already-consumed stream.
                        let stored = source
                            .lock()
                            .expect("carry source mutex poisoned")
                            .error
                            .take();
                        return Err(stored.unwrap_or(error));
                    }
                };
                cursor += *len;
                // The part's request may have completed (any HTTP status,
                // including an early-abort 4xx/5xx) without draining the whole
                // body. Realign the shared source to `cursor` before the next
                // part, or the next part's sub-stream would forward this part's
                // leftover bytes under the next part's Content-Length.
                drain_carry_source_to(Arc::clone(&source), cursor).await?;
                result
            }
        };
        results.push(capture_redirect_result(result, &redirect.result_capture));
    }
    // A source longer than the summed declared part lengths would silently drop
    // its surplus, letting a truncated object commit — reject a non-empty
    // residual (leftover carry or an undrained trailing chunk). Only when
    // the stream actually backed at least one part; an all-`Empty`/`Inline`
    // batch never draws from it and must not be newly rejected.
    // The trailing `next_chunk` (checking for surplus) can block on the write
    // body's `recv_blocking`, so run the probe on the blocking pool rather than
    // an async worker (same hazard as the deficit drain above).
    if saw_user_bytes {
        ensure_carry_source_eof(
            source,
            "write body is longer than the summed multipart redirect part lengths",
        )
        .await?;
    }
    Ok(RedirectResultBatch { results })
}

/// Consume any declared bytes that the HTTP client did not pull because the
/// origin returned a response before draining the request body. This validates
/// short streams and realigns multipart parts without blocking an async worker.
async fn drain_carry_source_to(source: Arc<Mutex<CarrySource>>, target: u64) -> Result<()> {
    let deficit = {
        let guard = source.lock().expect("carry source mutex poisoned");
        target.saturating_sub(guard.consumed)
    };
    if deficit == 0 {
        return Ok(());
    }
    tokio::task::spawn_blocking(move || {
        let mut drain = carry_part_stream(source, deficit);
        while let Some(item) = drain.next_chunk() {
            item?;
        }
        Ok::<(), Error>(())
    })
    .await
    .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?
}

/// Prove that a streamed write body reaches true EOF after its declared
/// `UserBytes` ranges. Empty chunks do not mean EOF, a non-empty chunk is
/// surplus, and a terminal source error must be surfaced rather than collapsed
/// into a clean end-of-body. The probe runs on the blocking pool because host
/// streams may use a blocking channel receive in `next_chunk`.
async fn ensure_carry_source_eof(
    source: Arc<Mutex<CarrySource>>,
    surplus_message: &'static str,
) -> Result<()> {
    tokio::task::spawn_blocking(move || {
        let mut guard = source.lock().expect("carry source mutex poisoned");
        if !guard.carry.is_empty() {
            return Err(Error::new(ErrorCode::InvalidArgument, surplus_message));
        }
        loop {
            match guard.stream.next_chunk() {
                None => return Ok(()),
                Some(Ok(chunk)) if chunk.is_empty() => continue,
                Some(Ok(_)) => {
                    return Err(Error::new(ErrorCode::InvalidArgument, surplus_message));
                }
                Some(Err(error)) => return Err(error),
            }
        }
    })
    .await
    .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?
}

/// Shared, stateful source for multipart streaming: owns the write body stream
/// and any bytes split off a chunk that straddled the previous part's length
/// boundary (the `carry`, which fronts the next part). Multipart parts are
/// driven strictly in sequence (each part's request drains before the next
/// begins), so the mutex is uncontended — it exists only to hand the source
/// between the per-part sub-streams while keeping each `'static + Send`.
struct CarrySource {
    stream: BodyStream,
    /// Bytes split off the previous part's straddling chunk, forwarded first
    /// on the next part. `bytes::Bytes` so the front-split is a cheap refcount
    /// slice rather than a copy.
    carry: bytes::Bytes,
    /// Total bytes actually pulled from this source (carry + stream) across all
    /// parts. Compared against the sum of declared part lengths after each part
    /// so a part whose request aborted before draining its body (e.g. an
    /// early-abort 4xx/5xx) is detected and realigned, rather than forwarding
    /// its leftover bytes into the next part.
    consumed: u64,
    /// The sub-stream's own terminal error (e.g. an `InvalidArgument` short
    /// body), stashed so a failed `send()` can surface it instead of the
    /// generic `Transient` the reqwest layer produces.
    error: Option<Error>,
}

/// A bounded sub-stream forwarding exactly `len` bytes from the shared
/// multipart `source`. The carry (bytes split off the previous part) is
/// forwarded first; then chunks are pulled from the underlying stream, and a
/// chunk that would overshoot the part boundary is split — its head finishes
/// this part and its tail becomes the source's carry for the next part. EOF
/// before `len` is a short body (`InvalidArgument`). Never buffers more than
/// one chunk.
fn carry_part_stream(source: Arc<Mutex<CarrySource>>, len: u64) -> BodyStream {
    let mut produced: u64 = 0;
    BodyStream::from_iter(std::iter::from_fn(move || {
        if produced >= len {
            return None;
        }
        let remaining = (len - produced) as usize;
        let mut guard = source.lock().expect("carry source mutex poisoned");
        // Forward the carry (the previous part's straddling tail) first.
        if !guard.carry.is_empty() {
            let take = remaining.min(guard.carry.len());
            let head = guard.carry.split_to(take);
            produced += take as u64;
            guard.consumed += take as u64;
            return Some(Ok(head.to_vec()));
        }
        match guard.stream.next_chunk() {
            None => {
                let err = Error::new(
                    ErrorCode::InvalidArgument,
                    format!("stream ended after {produced} bytes; redirect part requested {len}"),
                );
                guard.error = Some(err.clone());
                Some(Err(err))
            }
            Some(Err(err)) => {
                guard.error = Some(err.clone());
                Some(Err(err))
            }
            Some(Ok(chunk)) => {
                if chunk.len() <= remaining {
                    produced += chunk.len() as u64;
                    guard.consumed += chunk.len() as u64;
                    Some(Ok(chunk))
                } else {
                    // Straddling chunk: forward the head, carry the tail into
                    // the source for the next part.
                    let chunk = bytes::Bytes::from(chunk);
                    let head = chunk.slice(..remaining);
                    guard.carry = chunk.slice(remaining..);
                    produced += remaining as u64;
                    guard.consumed += remaining as u64;
                    Some(Ok(head.to_vec()))
                }
            }
        }
    }))
}

/// 408 / 429 / 500 / 502 / 503 / 504.
fn http_status_is_retryable(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

/// Bytes of a failed redirected read's body kept for its provider error code.
/// An S3-style XML error document fits well within this.
const READ_ERROR_BODY_CAPTURE_BYTES: usize = 1024;

/// How long a failed response's body may take to arrive. A slower body ends
/// the capture, and the status alone classifies the failure.
const READ_ERROR_BODY_CAPTURE_TIMEOUT: Duration = Duration::from_secs(2);

/// Provider codes that reject the credential the redirect was signed with.
const CREDENTIAL_REJECTED_CODES: &[&str] = &[
    "InvalidAccessKeyId",
    "SignatureDoesNotMatch",
    "InvalidToken",
];

/// Provider codes that report the signing credential as expired.
const CREDENTIAL_EXPIRED_CODES: &[&str] = &["ExpiredToken", "TokenRefreshRequired"];

/// ASCII response headers. A present `Date` that is not one valid HTTP-date,
/// and a `Last-Modified` whose repeated values disagree or are not ASCII, are
/// retained as empty values so cache admission fails closed. `Last-Modified`
/// is otherwise kept verbatim: a producer's declared `mtime_format` parses it.
fn response_headers(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut captured: Vec<_> = headers
        .iter()
        .filter(|(name, _)| {
            *name != reqwest::header::DATE && *name != reqwest::header::LAST_MODIFIED
        })
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    if let Some(date) = parallel::response_http_date(headers, reqwest::header::DATE.as_str()) {
        captured.push((reqwest::header::DATE.as_str().into(), date.into()));
    }
    let mut modified = headers.get_all(reqwest::header::LAST_MODIFIED).iter();
    if let Some(first) = modified.next() {
        let value = first
            .to_str()
            .ok()
            .filter(|_| modified.all(|value| value == first))
            .unwrap_or_default();
        captured.push((reqwest::header::LAST_MODIFIED.as_str().into(), value.into()));
    }
    captured
}

/// The start of a failed response's body.
struct ErrorBody {
    bytes: Vec<u8>,
    /// Whether the capture reached the end of the body or the byte cap. A
    /// transport error or the capture deadline leaves it incomplete.
    complete: bool,
}

/// Captures at most [`READ_ERROR_BODY_CAPTURE_BYTES`] of a failed response's
/// body, for no longer than [`READ_ERROR_BODY_CAPTURE_TIMEOUT`].
async fn capture_error_body(mut response: reqwest::Response) -> ErrorBody {
    let mut bytes = Vec::new();
    let capture = async {
        while bytes.len() < READ_ERROR_BODY_CAPTURE_BYTES {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    let take = chunk.len().min(READ_ERROR_BODY_CAPTURE_BYTES - bytes.len());
                    bytes.extend_from_slice(&chunk[..take]);
                }
                Ok(None) => return true,
                Err(_) => return false,
            }
        }
        true
    };
    let complete = tokio::time::timeout(READ_ERROR_BODY_CAPTURE_TIMEOUT, capture)
        .await
        .unwrap_or(false);
    ErrorBody { bytes, complete }
}

/// The message suffix that describes a captured error body: its sanitized
/// provider code, its length when it carries none, or nothing when empty.
fn provider_trail(body: &[u8]) -> String {
    match ovstorage_plugin::provider_error::xml_code(body) {
        Some(code) => format!(": {code}"),
        None if body.is_empty() => String::new(),
        None => format!(
            ": no provider error code; {} byte body suppressed",
            body.len()
        ),
    }
}

/// The retryable error for a redirected read whose status the follower
/// retries. It stays `Transient`. On the `last_attempt`, whose error reaches
/// the caller, it carries the provider code, so a caller whose retry budget
/// runs out still sees why the origin refused. Earlier attempts drop the
/// response unread, so a stalled error body never delays the next attempt.
async fn retryable_redirect_read_failure(
    response: reqwest::Response,
    phase: &str,
    last_attempt: bool,
) -> Error {
    let status = response.status().as_u16();
    let trail = if last_attempt {
        provider_trail(&capture_error_body(response).await.bytes)
    } else {
        String::new()
    };
    Error::new(
        ErrorCode::Transient,
        format!("{phase} returned HTTP {status} (retryable){trail}"),
    )
}

/// Classifies a failed redirected-read response from its status, headers,
/// and the start of its body. A 400 whose body never arrived stays
/// `Transient`: it may be S3's retryable `RequestTimeout`.
async fn redirect_read_failure(response: reqwest::Response) -> Error {
    let status = response.status().as_u16();
    let headers = response_headers(response.headers());
    let body = capture_error_body(response).await;
    if status == 400
        && !body.complete
        && ovstorage_plugin::provider_error::xml_code(&body.bytes).is_none()
    {
        return Error::new(
            ErrorCode::Transient,
            "redirect read returned HTTP 400: error body unavailable",
        );
    }
    map_redirect_read_status(status, &headers, &body.bytes)
}

/// HTTP status surfaced after redirect-follow exhausts retries. A 412 is
/// `PreconditionFailed` with the response ETag in `ErrorContext::Identity`.
/// A 3xx is `Unsupported`: terminal, never retried, never chased.
///
/// `body` is the captured start of the response body. Only its provider
/// `<Code>`, sanitized by [`ovstorage_plugin::provider_error::xml_code`],
/// reaches the error. The code takes precedence over the status: a code that
/// rejects the signing credential maps to `AuthRequired`, and one that
/// reports it expired maps to `CredentialExpired`, whatever the status. The
/// status decides the rest. S3's 400 `RequestTimeout` stays `Transient`; any
/// other 4xx without a dedicated code is a non-retryable `InvalidArgument`.
pub(crate) fn map_redirect_read_status(
    status: u16,
    headers: &[(String, String)],
    body: &[u8],
) -> Error {
    // A 3xx answered to a presigned request is neither retryable nor
    // followable: the signature binds the request to the origin it was signed
    // for, so a hop to another host (S3's wrong-region 301, a new bucket's 307)
    // can only 403 there, and a content cache such as UCC's nginx stores
    // 301/302 for 30 s, which would make a blind retry loop sticky. Surface
    // the target host — not the Location itself, which may carry another
    // signature — so the operator can fix the endpoint or region the backend
    // signs against.
    if (300..400).contains(&status) {
        let target = header_value(headers, Some("location"))
            .and_then(|location| url::Url::parse(location).ok())
            .and_then(|location| location.host_str().map(str::to_owned));
        let message = match target {
            Some(host) => format!(
                "redirect read returned HTTP {status} pointing at {host}; the follower does \
                 not chase a second redirect because the signed request is bound to the \
                 origin it was signed for"
            ),
            None => format!(
                "redirect read returned HTTP {status} without a resolvable Location; the \
                 follower does not chase a second redirect"
            ),
        };
        return Error::new(ErrorCode::Unsupported, message);
    }
    let provider_code = ovstorage_plugin::provider_error::xml_code(body);
    let message = format!(
        "redirect read returned HTTP {status}{}",
        provider_trail(body)
    );
    let provider_code = provider_code.as_deref();
    if provider_code.is_some_and(|code| CREDENTIAL_REJECTED_CODES.contains(&code)) {
        return Error::new(ErrorCode::AuthRequired, message).with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("credential_rejected".into()),
            expired_at: None,
        });
    }
    if provider_code.is_some_and(|code| CREDENTIAL_EXPIRED_CODES.contains(&code)) {
        return Error::new(ErrorCode::CredentialExpired, message);
    }
    let code = match status {
        400 if provider_code == Some("RequestTimeout") => ErrorCode::Transient,
        401 => ErrorCode::AuthRequired,
        403 => ErrorCode::PermissionDenied,
        404 | 410 => ErrorCode::NotFound,
        405 => ErrorCode::Unsupported,
        408 | 504 => ErrorCode::DeadlineExceeded,
        409 => ErrorCode::Conflict,
        412 => ErrorCode::PreconditionFailed,
        423 => ErrorCode::Locked,
        429 | 503 => ErrorCode::ResourceExhausted,
        400..=499 => ErrorCode::InvalidArgument,
        500 | 502 => ErrorCode::Transient,
        status => ovstorage_layer::http_status_error_code(status),
    };
    let error = Error::new(code, message);
    if status == 412 {
        error.with_context(ErrorContext::Identity {
            new_etag: header_value(headers, Some("etag")).map(|raw| normalize_wire_etag(raw).0),
        })
    } else {
        error
    }
}

/// Non-idempotent verbs pass through without retry.
fn http_method_is_idempotent(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "GET" | "HEAD" | "PUT" | "DELETE" | "OPTIONS"
    )
}

/// Retries idempotent methods on `Transient` + retryable HTTP statuses;
/// honors a `Retry-After` header (seconds) for the next delay.
async fn execute_redirect_request_with_retry(
    transport: &RedirectTransport,
    request: &HttpRequest,
    body: &[u8],
    response_body_max_bytes: u32,
    retry_cfg: &retry::RetryConfig,
) -> Result<RedirectResult> {
    if !http_method_is_idempotent(&request.method) {
        return execute_redirect_request(transport, request, body, response_body_max_bytes).await;
    }
    retry::with_http_retry_async(retry_cfg, |_attempt| async {
        match execute_redirect_request(transport, request, body, response_body_max_bytes).await {
            Ok(result) if http_status_is_retryable(result.status_code) => {
                let hint = retry_after_seconds(&result.captured_headers)
                    .map(std::time::Duration::from_secs);
                retry::RetryStep::RetryAfter(
                    Error::new(
                        ErrorCode::Transient,
                        format!("redirect returned HTTP {} (retryable)", result.status_code),
                    ),
                    hint,
                )
            }
            Ok(result) => retry::RetryStep::Done(result),
            Err(error) if retry::is_retryable(error.code()) => {
                retry::RetryStep::RetryAfter(error, None)
            }
            Err(error) => retry::RetryStep::Failed(error),
        }
    })
    .await
}

/// The streaming counterpart of [`execute_redirect_request_with_retry`]: drives
/// a streaming request and, on an idempotent verb, retries retryable HTTP
/// statuses / transient errors by re-creating the body with `make_stream` (a
/// fresh, rewound read) on each attempt. `content_length` frames the request
/// explicitly (redirect targets such as S3 UploadPart reject chunked bodies). A
/// non-idempotent verb makes a single attempt. A `make_stream` failure (the
/// local re-read itself failing) is terminal — it won't self-heal within the
/// retry window.
async fn execute_streaming_request_with_retry(
    transport: &RedirectTransport,
    request: &HttpRequest,
    content_length: u64,
    response_body_max_bytes: u32,
    retry_cfg: &retry::RetryConfig,
    mut make_stream: impl FnMut() -> Result<BodyStream>,
) -> Result<RedirectResult> {
    if !http_method_is_idempotent(&request.method) {
        let stream = make_stream()?;
        return execute_streaming_request(
            transport,
            request,
            stream,
            Some(content_length),
            response_body_max_bytes,
        )
        .await;
    }
    retry::with_http_retry_async(retry_cfg, |_attempt| {
        // Re-created per attempt so a retry sends the body from the start.
        let stream = make_stream();
        async move {
            let stream = match stream {
                Ok(stream) => stream,
                Err(error) => return retry::RetryStep::Failed(error),
            };
            match execute_streaming_request(
                transport,
                request,
                stream,
                Some(content_length),
                response_body_max_bytes,
            )
            .await
            {
                Ok(result) if http_status_is_retryable(result.status_code) => {
                    let hint = retry_after_seconds(&result.captured_headers)
                        .map(std::time::Duration::from_secs);
                    retry::RetryStep::RetryAfter(
                        Error::new(
                            ErrorCode::Transient,
                            format!("redirect returned HTTP {} (retryable)", result.status_code),
                        ),
                        hint,
                    )
                }
                Ok(result) => retry::RetryStep::Done(result),
                Err(error) if retry::is_retryable(error.code()) => {
                    retry::RetryStep::RetryAfter(error, None)
                }
                Err(error) => retry::RetryStep::Failed(error),
            }
        }
    })
    .await
}

fn retry_after_seconds(headers: &[(String, String)]) -> Option<u64> {
    header_value(headers, Some("retry-after"))?
        .trim()
        .parse::<u64>()
        .ok()
}

pub(crate) fn capture_redirect_result(
    mut result: RedirectResult,
    capture: &ResultCapture,
) -> RedirectResult {
    if !capture.headers.is_empty() {
        result.captured_headers.retain(|(name, _)| {
            capture
                .headers
                .iter()
                .any(|wanted| wanted.eq_ignore_ascii_case(name))
        });
    }
    let max = capture.body_max_bytes as usize;
    if max == 0 {
        result.captured_body.clear();
    } else if result.captured_body.len() > max {
        result.captured_body.truncate(max);
    }
    result
}

pub(crate) fn ensure_redirect_fresh(expires_at: SystemTime) -> Result<()> {
    if expires_at <= SystemTime::now() {
        return Err(Error::new(
            ErrorCode::RedirectExpired,
            "redirect expired before it could be followed",
        ));
    }
    Ok(())
}

pub(crate) fn ensure_read_redirect_valid(redirect: &ReadRedirect) -> Result<()> {
    ensure_redirect_fresh(redirect.expires_at)?;
    let method =
        reqwest::Method::from_bytes(redirect.request.method.as_bytes()).map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("redirect HTTP method is invalid: {error}"),
            )
        })?;
    if method != reqwest::Method::GET && method != reqwest::Method::HEAD {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "read redirect method '{}' is not permitted",
                redirect.request.method
            ),
        ));
    }
    ensure_redirect_scope(
        &redirect.request.url,
        &redirect.scope,
        redirect.scope.operations.read,
        "read",
    )
}

fn ensure_write_redirect_valid(redirect: &WriteRedirect) -> Result<()> {
    ensure_redirect_fresh(redirect.expires_at)?;
    let method =
        reqwest::Method::from_bytes(redirect.request.method.as_bytes()).map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("redirect HTTP method is invalid: {error}"),
            )
        })?;
    if method != reqwest::Method::PUT
        && method != reqwest::Method::POST
        && method != reqwest::Method::PATCH
    {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!(
                "write redirect method '{}' is not permitted",
                redirect.request.method
            ),
        ));
    }
    ensure_redirect_scope(
        &redirect.request.url,
        &redirect.scope,
        redirect.scope.operations.write,
        "write",
    )
}

/// Validate the capability carried beside a redirect before any network or
/// filesystem access. Parsing both URLs canonicalizes dot segments, and the
/// origin-plus-path comparison prevents textual-prefix tricks such as
/// `bucket.example.evil` or `/allowed/../outside`.
fn ensure_redirect_scope(
    request_url: &str,
    scope: &RedirectScope,
    operation_allowed: bool,
    operation: &str,
) -> Result<()> {
    ensure_redirect_fresh(scope.expires_at)?;
    if !operation_allowed {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            format!("redirect scope does not permit {operation}"),
        ));
    }
    if scope.physical_url_prefix.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "redirect scope physical_url_prefix is empty",
        ));
    }
    let request = url::Url::parse(request_url).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect URL is invalid: {error}"),
        )
    })?;
    // The backend that minted this redirect also wrote its scope, so the
    // scope comparison below can never catch a redirect the backend itself
    // aimed at a cloud instance-metadata endpoint. Every executor — buffered
    // and streaming, read and write, first attempt, re-mint and mid-stream
    // resume — validates through here before a socket opens, which makes this
    // the one place the destination host is refused for every connection.
    ovstorage_plugin::instance_metadata::refuse_instance_metadata(&request)?;
    let mut prefix = url::Url::parse(&scope.physical_url_prefix).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect scope physical_url_prefix is invalid: {error}"),
        )
    })?;
    // Several redirect producers use the complete presigned target as the
    // physical prefix. Query parameters and fragments do not participate in
    // the authority/path scope, so normalize them away instead of rejecting a
    // valid signed redirect.
    prefix.set_query(None);
    prefix.set_fragment(None);

    let same_authority = request.scheme() == prefix.scheme()
        && request.username() == prefix.username()
        && request.password() == prefix.password()
        && request.host_str() == prefix.host_str()
        && request.port_or_known_default() == prefix.port_or_known_default();
    let path_matches = if request.scheme() == "file" && prefix.scheme() == "file" {
        // Scope file redirects in the same decoded representation used by
        // `to_file_path`. An encoded separator such as `%2F` can otherwise
        // pass the URL-path prefix check and decode into `../` traversal when
        // the file arm opens it.
        let request_path = request
            .to_file_path()
            .map_err(|_| Error::new(ErrorCode::InvalidArgument, "file redirect URL is invalid"))?;
        let prefix_path = prefix.to_file_path().map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "file redirect scope physical_url_prefix is invalid",
            )
        })?;
        let contains_parent = |path: &std::path::Path| {
            path.components()
                .any(|component| component == std::path::Component::ParentDir)
        };
        let lexically_scoped = !contains_parent(&request_path)
            && !contains_parent(&prefix_path)
            && (request_path == prefix_path || request_path.starts_with(&prefix_path));
        if lexically_scoped {
            // A lexical descendant can still escape through a symlinked parent
            // (for example, allowed/out -> /etc). Reject every existing
            // descendant component that is a symlink before the file arm can
            // follow it. PUT may safely replace a symlink at the final target
            // via atomic rename, so only read inspects the leaf itself.
            ensure_no_symlinked_file_descendant(&prefix_path, &request_path, operation == "read")?;
        }
        lexically_scoped
    } else {
        let prefix_path = prefix.path();
        let request_path = request.path();
        request_path == prefix_path
            || request_path
                .strip_prefix(prefix_path)
                .is_some_and(|suffix| prefix_path.ends_with('/') || suffix.starts_with('/'))
    };
    if !same_authority || !path_matches {
        return Err(Error::new(
            ErrorCode::PermissionDenied,
            "redirect URL falls outside its physical_url_prefix scope",
        ));
    }
    Ok(())
}

fn ensure_no_symlinked_file_descendant(
    prefix: &std::path::Path,
    request: &std::path::Path,
    inspect_leaf: bool,
) -> Result<()> {
    let relative = request.strip_prefix(prefix).map_err(|_| {
        Error::new(
            ErrorCode::PermissionDenied,
            "file redirect falls outside its physical root",
        )
    })?;
    let mut components: Vec<_> = relative.components().collect();
    if !inspect_leaf {
        components.pop();
    }
    let mut current = prefix.to_path_buf();
    for component in components {
        current.push(component.as_os_str());
        match std::fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(Error::new(
                    ErrorCode::PermissionDenied,
                    "file redirect scope does not permit symlink traversal",
                ));
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                // Once an ancestor is absent, no deeper component exists yet.
                break;
            }
            Err(error) => return Err(io_error(error)),
        }
    }
    Ok(())
}

pub(crate) fn read_redirect_is_safely_delegable(redirect: &ReadRedirect) -> bool {
    redirect_is_delegable(redirect.scope.credential, &redirect.request.headers)
}

/// Convert a reqwest failure without retaining its request URL. `Error::new`
/// also scans arbitrary text for embedded credentials, covering nested source
/// messages while the primary signed URL is removed at the source.
fn reqwest_transient_error(error: reqwest::Error) -> Error {
    let message = error.without_url().to_string();
    Error::new(ErrorCode::Transient, redact_message(&message).into_owned())
}

pub(crate) fn redirect_body_bytes(body: &[u8], source: &RedirectBodySource) -> Result<Vec<u8>> {
    match source {
        RedirectBodySource::Empty => Ok(Vec::new()),
        RedirectBodySource::Inline(bytes) => Ok(bytes.clone()),
        RedirectBodySource::UserBytes { offset, len } => {
            let offset = *offset as usize;
            let len = *len as usize;
            let end = offset.checked_add(len).ok_or_else(|| {
                Error::new(ErrorCode::InvalidArgument, "redirect body range overflows")
            })?;
            body.get(offset..end)
                .map(|slice| slice.to_vec())
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "redirect body range exceeds the write body",
                    )
                })
        }
    }
}

/// Dispatch a buffered redirect by URL scheme.
///
/// `http` and `https` use the transport's write client, so every framing header
/// — `Host` above all — is derived from the URL authority. That matters because a
/// presigned redirect signs `host` (including a non-default port) into the
/// signature: an origin that recomputes the canonical request, as MinIO does,
/// rejects any replay whose `Host` disagrees with the signed value.
pub(crate) async fn execute_redirect_request(
    transport: &RedirectTransport,
    request: &HttpRequest,
    body: &[u8],
    response_body_max_bytes: u32,
) -> Result<RedirectResult> {
    let url = url::Url::parse(&request.url).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect URL is invalid: {error}"),
        )
    })?;
    match url.scheme() {
        "file" => execute_file_redirect(request, &url, body).await,
        "http" | "https" => {
            execute_reqwest_redirect(transport, request, body, response_body_max_bytes).await
        }
        scheme => Err(Error::new(
            ErrorCode::Unsupported,
            format!("redirect scheme '{scheme}' is not supported"),
        )),
    }
}

/// Enforce the caller's pin against a declared Strong etag, a strong wire ETag,
/// or a declared Strong custom validator, in that order.
fn validate_redirect_read_pin(
    parsing: &ResponseParsing,
    headers: &[(String, String)],
    if_match: Option<&str>,
) -> Result<()> {
    if let Some(declared) = parsing
        .declared_etag
        .as_deref()
        .filter(|value| !value.is_empty())
    {
        let Some(pin) = if_match else {
            return Ok(());
        };
        if parsing.etag_strength != EtagStrength::Strong {
            return Ok(());
        }
        if declared != pin {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                "redirect declared validator does not match the read pin",
            )
            .with_context(ErrorContext::Identity {
                new_etag: Some(declared.to_string()),
            }));
        }
        return Ok(());
    }
    let (Some(header), Some(pin)) = (parsing.etag_header.as_deref(), if_match) else {
        return Ok(());
    };
    let (matches, new_etag) = if header.eq_ignore_ascii_case("etag") {
        // A producer that enforced a distinct pin upstream can retain the
        // HTTP ETag for metadata and resume without comparing it to that pin.
        if parsing.etag_strength == EtagStrength::Weak {
            return Ok(());
        }
        let Some(value) = header_value(headers, Some(header)) else {
            return Ok(());
        };
        let (value, strength) = normalize_wire_etag(value);
        if strength != EtagStrength::Strong {
            return Ok(());
        }
        (value == normalize_wire_etag(pin).0, Some(value))
    } else {
        if parsing.etag_strength != EtagStrength::Strong {
            return Ok(());
        }
        let Some(value) =
            header_value(headers, Some(header)).filter(|value| !value.trim().is_empty())
        else {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "redirect response validator header '{header}' is missing or empty for a pinned read"
                ),
            )
            .with_context(ErrorContext::Identity { new_etag: None }));
        };
        (
            value.trim().trim_matches('"') == pin.trim().trim_matches('"'),
            Some(value.to_string()),
        )
    };
    if !matches {
        return Err(Error::new(
            ErrorCode::PreconditionFailed,
            format!("redirect response validator header '{header}' does not match the read pin"),
        )
        .with_context(ErrorContext::Identity { new_etag }));
    }
    Ok(())
}

pub(crate) fn redirect_info_from_result(
    address: Url,
    parsing: &ResponseParsing,
    result: &RedirectResult,
    captured_body_is_complete: bool,
) -> ObjectInfo {
    let declared = parsing.declared_etag.as_deref().filter(|v| !v.is_empty());
    let (etag, etag_strength) = if let Some(declared) = declared {
        (Some(declared.to_string()), parsing.etag_strength)
    } else {
        let etag_header = parsing.etag_header.as_deref();
        match header_value(&result.captured_headers, etag_header) {
            Some(value) if etag_header.is_some_and(|name| name.eq_ignore_ascii_case("etag")) => {
                let (etag, strength) = normalize_wire_etag(value);
                (Some(etag), strength)
            }
            Some(value) => {
                let strength = if value.is_empty() {
                    EtagStrength::Unspecified
                } else {
                    parsing.etag_strength
                };
                (Some(value.to_string()), strength)
            }
            None => (None, EtagStrength::Unspecified),
        }
    };
    let size = if result.status_code == 206 {
        // Content-Length on a 206 is the selected span, not the object. The
        // validated Content-Range total is the only trustworthy object size.
        header_value(&result.captured_headers, Some("content-range"))
            .and_then(parse_content_range)
            .and_then(|range| range.total)
    } else {
        header_value(&result.captured_headers, parsing.size_header.as_deref())
            .and_then(|value| value.parse::<u64>().ok())
            .or_else(|| captured_body_is_complete.then_some(result.captured_body.len() as u64))
    };
    let mtime = header_value(&result.captured_headers, parsing.mtime_header.as_deref())
        .and_then(|value| parse_mtime(value, parsing.mtime_format));
    let mut system_metadata = if parsing.system_metadata_headers.is_empty() {
        None
    } else {
        let mut metadata = SystemMetadata::new();
        for wanted in &parsing.system_metadata_headers {
            if let Some(value) = header_value(&result.captured_headers, Some(wanted)) {
                metadata.insert(wanted.to_ascii_lowercase(), value.to_string());
            }
        }
        (!metadata.is_empty()).then_some(metadata)
    };
    // Carry the HTTP response `Date` on etag-less `size + mtime` results so
    // `byte_cache` can apply RFC 9110 §8.8.2.2 (`Date - Last-Modified >= 60s`)
    // without client/server clock skew.
    if (etag.is_none() || etag_strength == EtagStrength::Unspecified)
        && size.is_some()
        && mtime.is_some()
        && system_metadata
            .as_ref()
            .is_none_or(|metadata| !metadata.contains_key("date"))
        && let Some(date) = header_value(&result.captured_headers, Some("date"))
    {
        system_metadata
            .get_or_insert_with(SystemMetadata::new)
            .insert("date".to_string(), date.to_string());
    }
    let user_metadata = user_metadata_from_prefixes(
        &result.captured_headers,
        &parsing.user_metadata_header_prefixes,
    );
    let mut checksums = ChecksumSet::default();
    for (algorithm, header_name) in &parsing.checksum_headers {
        if let Some(bytes) =
            redirect_checksum_value(&result.captured_headers, header_name, algorithm)
        {
            checksums.insert(algorithm.clone(), bytes);
        }
    }
    ObjectInfo {
        etag_strength,
        address,
        kind: ObjectKind::File,
        etag,
        version: header_value(&result.captured_headers, parsing.version_header.as_deref())
            .map(str::to_string),
        size,
        mtime,
        checksums,
        effective_permissions: None,
        system_metadata,
        user_metadata,
        modified_by: None,
        versioned_address: None,
    }
}

fn redirect_checksum_value(
    headers: &[(String, String)],
    name: &str,
    algorithm: &ChecksumAlgorithm,
) -> Option<Vec<u8>> {
    if name.eq_ignore_ascii_case("x-goog-hash") {
        return extract_x_goog_hash(headers, algorithm.as_str()).map(String::into_bytes);
    }
    let raw = header_value(headers, Some(name))?;
    if is_s3_checksum_header(name) {
        if !s3_checksum_covers_object(algorithm.as_str(), raw, headers) {
            return None;
        }
        if let Some(digest) = parse_s3_checksum(algorithm.as_str(), raw, None) {
            return Some(digest);
        }
    }
    // A redirect can bind the same header name to another representation,
    // such as hexadecimal SHA-256. Propagate the producer's value.
    Some(raw.trim().trim_matches('"').as_bytes().to_vec())
}

fn user_metadata_from_prefixes(
    headers: &[(String, String)],
    prefixes: &[String],
) -> Option<UserMetadata> {
    if prefixes.is_empty() {
        return None;
    }
    let prefixes: Vec<String> = prefixes
        .iter()
        .map(|prefix| prefix.to_ascii_lowercase())
        .collect();
    let mut metadata = UserMetadata::new();
    for (name, value) in headers {
        let lower_name = name.to_ascii_lowercase();
        for prefix in &prefixes {
            let Some(key) = lower_name.strip_prefix(prefix) else {
                continue;
            };
            if !key.is_empty() {
                metadata.insert(key.to_string(), value.to_string());
            }
            break;
        }
    }
    (!metadata.is_empty()).then_some(metadata)
}

pub(crate) fn header_value<'a>(
    headers: &'a [(String, String)],
    name: Option<&str>,
) -> Option<&'a str> {
    let name = name?;
    headers
        .iter()
        .find(|(candidate, _)| candidate.eq_ignore_ascii_case(name))
        .map(|(_, value)| value.as_str())
}

/// Offset `UNIX_EPOCH` by a signed second count plus nanoseconds, yielding
/// `None` when the instant falls outside the platform's representable range.
///
/// `SystemTime`'s `Add`/`Sub` panic on overflow, and the seconds arrive from an
/// origin-controlled response header — Windows' `FILETIME` epoch is 1601, so a
/// year-1000 timestamp is unrepresentable there while parsing fine here.
fn system_time_from_unix(seconds: i64, nanos: u32) -> Option<SystemTime> {
    let whole = if seconds >= 0 {
        UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds as u64))
    } else {
        UNIX_EPOCH.checked_sub(std::time::Duration::from_secs(seconds.unsigned_abs()))
    }?;
    whole.checked_add(std::time::Duration::from_nanos(u64::from(nanos)))
}

pub(crate) fn parse_mtime(value: &str, format: MtimeFormat) -> Option<SystemTime> {
    match format {
        MtimeFormat::UnixSeconds => value
            .parse::<u64>()
            .ok()
            .and_then(|seconds| UNIX_EPOCH.checked_add(std::time::Duration::from_secs(seconds))),
        MtimeFormat::Rfc1123 => httpdate::parse_http_date(value).ok(),
        MtimeFormat::Iso8601 => time::OffsetDateTime::parse(
            value,
            &time::format_description::well_known::Iso8601::DEFAULT,
        )
        .ok()
        .and_then(|datetime| {
            system_time_from_unix(datetime.unix_timestamp(), datetime.nanosecond())
        }),
    }
}

pub(crate) async fn execute_file_redirect(
    request: &HttpRequest,
    url: &url::Url,
    body: &[u8],
) -> Result<RedirectResult> {
    let path = url
        .to_file_path()
        .map_err(|_| Error::new(ErrorCode::InvalidArgument, "file redirect URL is invalid"))?;
    match request.method.as_str() {
        "GET" => {
            let bytes = tokio::fs::read(path).await.map_err(io_error)?;
            Ok(RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: bytes,
            })
        }
        "PUT" => {
            // Use the same O_EXCL staging + atomic rename primitive as the
            // streamed arm. Writing in place would follow a pre-existing
            // destination symlink and could leave a truncated file on error.
            let stream = BodyStream::from_iter(vec![Ok(body.to_vec())].into_iter());
            execute_file_streaming_request(request, url, stream).await
        }
        method => Err(Error::new(
            ErrorCode::Unsupported,
            format!("file redirect method '{method}' is not supported"),
        )),
    }
}

/// Each pull goes through `spawn_blocking` so a caller iterator that
/// does blocking I/O won't park a runtime worker.
fn body_stream_to_async(
    stream: BodyStream,
) -> impl futures::Stream<Item = std::io::Result<Vec<u8>>> + Send + 'static {
    futures::stream::unfold(Some(stream), |state| async move {
        let mut s = state?;
        match tokio::task::spawn_blocking(move || (s.next_chunk(), s)).await {
            Ok((Some(Ok(bytes)), s)) => Some((Ok(bytes), Some(s))),
            Ok((Some(Err(err)), _)) => Some((Err(std::io::Error::other(err.to_string())), None)),
            Ok((None, _)) => None,
            Err(join_err) => Some((Err(std::io::Error::other(join_err.to_string())), None)),
        }
    })
}

/// `file://` streams chunk-by-chunk to disk; http/https stream the body with
/// an explicit `Content-Length` when `content_length` is known (redirect
/// targets such as S3 UploadPart reject chunked transfer encoding), falling
/// back to chunked when it is `None`.
async fn execute_streaming_request(
    transport: &RedirectTransport,
    request: &HttpRequest,
    stream: BodyStream,
    content_length: Option<u64>,
    response_body_max_bytes: u32,
) -> Result<RedirectResult> {
    let url = url::Url::parse(&request.url).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect URL is invalid: {error}"),
        )
    })?;
    match url.scheme() {
        "file" => execute_file_streaming_request(request, &url, stream).await,
        "http" | "https" => {
            execute_reqwest_streaming_request(
                transport,
                request,
                stream,
                content_length,
                response_body_max_bytes,
            )
            .await
        }
        scheme => Err(Error::new(
            ErrorCode::Unsupported,
            format!("streaming redirect scheme '{scheme}' is not supported"),
        )),
    }
}

async fn execute_file_streaming_request(
    request: &HttpRequest,
    url: &url::Url,
    stream: BodyStream,
) -> Result<RedirectResult> {
    if request.method != "PUT" {
        return Err(Error::new(
            ErrorCode::Unsupported,
            format!(
                "file streaming redirect method '{}' is not supported",
                request.method
            ),
        ));
    }
    let path = url
        .to_file_path()
        .map_err(|_| Error::new(ErrorCode::InvalidArgument, "file redirect URL is invalid"))?;
    if let Some(parent) = path.parent() {
        tokio::fs::create_dir_all(parent).await.map_err(io_error)?;
    }
    // Stage + atomically rename off the runtime (the `BodyStream` iterator is
    // blocking): a short/errored/cancelled body never leaves a partial prefix
    // at the target, and the staging file is an O_EXCL temp with restrictive
    // perms whose RAII guard removes it unless the write completes cleanly.
    tokio::task::spawn_blocking(move || write_streamed_file_atomically(&path, stream))
        .await
        .map_err(|err| Error::new(ErrorCode::Internal, err.to_string()))??;
    Ok(RedirectResult {
        status_code: 200,
        captured_headers: Vec::new(),
        captured_body: Vec::new(),
    })
}

/// Stream `stream` to a randomized same-directory temp file and atomically
/// rename it onto `path`. Security properties (hardening, matching
/// `SpooledReplayBody`):
///
/// - The staging file is a `tempfile::NamedTempFile` — `O_EXCL` on a random
///   name (0600), so a local attacker cannot pre-create it as a symlink and
///   have the follower truncate an arbitrary target (the old predictable
///   `.name.ovstaging-<pid>-<seq>` opened with `File::create` did exactly
///   that). The temp is created via the crate's collision-retry loop, so PID
///   reuse is a non-issue.
/// - The `NamedTempFile` is an armed RAII guard: on any early return (short
///   body, chunk error, panic, cancellation) it drops and removes the staged
///   bytes. It is disarmed only by `persist`, after a clean full-length write.
/// - `persist` renames over `path`, replacing whatever is there (a regular
///   file or a symlink) with our regular file; it never writes *through* an
///   existing symlink, so a symlinked destination's target is left untouched.
/// - An atomic rename swaps inodes, which would drop the prior file's mode; to
///   avoid a silent `0600 -> 0644` downgrade the destination's existing mode is
///   copied onto the temp before the rename (regular-file destinations only —
///   a symlinked destination has no meaningful mode to carry over).
fn write_streamed_file_atomically(path: &std::path::Path, mut stream: BodyStream) -> Result<()> {
    use std::io::Write as _;
    // Same directory as the destination so the final rename is atomic (same
    // filesystem). An empty parent (a bare file name) means the current dir.
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(std::path::Path::to_path_buf)
        .unwrap_or_else(|| std::path::PathBuf::from("."));
    let mut temp = tempfile::NamedTempFile::new_in(&parent).map_err(io_error)?;
    loop {
        match stream.next_chunk() {
            None => break,
            // The `NamedTempFile` guard removes the staged bytes on this
            // early return.
            Some(Err(err)) => return Err(err),
            Some(Ok(bytes)) => temp.as_file_mut().write_all(&bytes).map_err(io_error)?,
        }
    }
    temp.as_file_mut().flush().map_err(io_error)?;
    temp.as_file_mut().sync_all().map_err(io_error)?;
    // Preserve the destination's existing mode across the inode swap. Use
    // `symlink_metadata` (no follow) so a symlinked destination is recognized
    // as such and skipped — we do not copy an unrelated target's mode.
    #[cfg(unix)]
    if let Ok(meta) = std::fs::symlink_metadata(path)
        && meta.file_type().is_file()
    {
        use std::os::unix::fs::PermissionsExt as _;
        // Copy only the rwx permission bits (`& 0o777`); never propagate the
        // setuid/setgid/sticky bits (`0o7000`) from the pre-existing destination
        // onto the freshly downloaded, externally-influenced content. Carrying
        // them across the atomic inode swap of a pre-seeded setuid destination
        // would be a privilege-escalation primitive. Mirrors the mask
        // already applied on the local-materialize path (redirect.rs:3259).
        let mode = meta.permissions().mode() & 0o777;
        temp.as_file()
            .set_permissions(std::fs::Permissions::from_mode(mode))
            .map_err(io_error)?;
    }
    // Atomic rename; only reached after a clean full-length write. `persist`
    // consumes (disarms) the RAII guard, and on failure the returned error
    // still owns the temp, which is then dropped and removed.
    temp.persist(path).map_err(|err| io_error(err.error))?;
    Ok(())
}

async fn execute_reqwest_streaming_request(
    transport: &RedirectTransport,
    request: &HttpRequest,
    stream: BodyStream,
    content_length: Option<u64>,
    response_body_max_bytes: u32,
) -> Result<RedirectResult> {
    let declared_content_length =
        validate_redirect_content_length(&request.headers, content_length)?;
    let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect HTTP method is invalid: {error}"),
        )
    })?;
    let body = reqwest::Body::wrap_stream(body_stream_to_async(stream));
    let mut builder = transport.request(method, &request.url);
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(name, value);
    }
    // A wrapped stream has unknown length, so reqwest defaults to chunked
    // transfer encoding. Add the known length only when the redirect did not
    // provide one. A redirect-provided value was validated above and is replayed
    // verbatim because it may be covered by a signature.
    if let Some(len) = content_length
        && declared_content_length.is_none()
    {
        builder = builder.header(reqwest::header::CONTENT_LENGTH, len);
    }
    let request = builder
        .body(body)
        .build()
        .map_err(reqwest_transient_error)?;
    let response = transport.send(request, RequestClass::Write, false).await?;
    response_to_redirect_result(response, response_body_max_bytes).await
}

pub(crate) async fn execute_reqwest_redirect(
    transport: &RedirectTransport,
    request: &HttpRequest,
    body: &[u8],
    response_body_max_bytes: u32,
) -> Result<RedirectResult> {
    validate_redirect_content_length(&request.headers, Some(body.len() as u64))?;
    let method = reqwest::Method::from_bytes(request.method.as_bytes()).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect HTTP method is invalid: {error}"),
        )
    })?;
    let mut builder = transport.request(method, &request.url);
    for (name, value) in &request.headers {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        builder = builder.header(name, value);
    }
    let request = builder
        .body(body.to_vec())
        .build()
        .map_err(reqwest_transient_error)?;
    let response = transport.send(request, RequestClass::Write, false).await?;
    response_to_redirect_result(response, response_body_max_bytes).await
}

/// Validate a redirect-provided `Content-Length` before constructing a request.
/// Exactly one literal value may be supplied. When the body length is known,
/// the literal must parse to that value; callers still replay the original text
/// because a presigned request may include it in its signature.
fn validate_redirect_content_length(
    headers: &[(String, String)],
    expected: Option<u64>,
) -> Result<Option<&str>> {
    let mut values = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.as_str());
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "redirect must provide exactly one Content-Length header",
        ));
    }
    // RFC 9110 `Content-Length` is `1*DIGIT`: Rust's integer parser is looser
    // (it accepts a leading `+`), so screen the digits before parsing rather
    // than letting a malformed value reach reqwest or the origin.
    let trimmed = value.trim();
    let declared = if trimmed.is_empty() || !trimmed.bytes().all(|byte| byte.is_ascii_digit()) {
        None
    } else {
        trimmed.parse::<u64>().ok()
    };
    let declared = declared.ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect Content-Length '{value}' is not a length"),
        )
    })?;
    if let Some(expected) = expected
        && declared != expected
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("redirect Content-Length {declared} disagrees with the {expected} byte body"),
        ));
    }
    Ok(Some(value))
}

async fn response_to_redirect_result(
    response: reqwest::Response,
    body_max_bytes: u32,
) -> Result<RedirectResult> {
    let status_code = response.status().as_u16();
    let captured_headers = response
        .headers()
        .iter()
        .filter_map(|(name, value)| {
            value
                .to_str()
                .ok()
                .map(|value| (name.as_str().to_string(), value.to_string()))
        })
        .collect();
    let max = usize::try_from(body_max_bytes).unwrap_or(usize::MAX);
    let mut captured_body = Vec::with_capacity(max.min(64 * 1024));
    if max > 0 {
        use futures::StreamExt as _;
        let mut body = response.bytes_stream();
        while captured_body.len() < max {
            let Some(chunk) = body.next().await else {
                break;
            };
            let chunk = chunk.map_err(reqwest_transient_error)?;
            let remaining = max - captured_body.len();
            captured_body.extend_from_slice(&chunk[..chunk.len().min(remaining)]);
        }
        // Dropping the stream here aborts any unread response bytes. The
        // capture limit is a memory and work bound, not post-hoc truncation.
    }
    Ok(RedirectResult {
        status_code,
        captured_headers,
        captured_body,
    })
}

// `body_stream_from_file` (64 KiB chunked `Body::LocalFile` streamer) and
// `io_error` live in `ovstorage-layer` so native backend plugins can reuse
// them. These crate-local re-exports keep wrapper and built-in backend imports
// concise.
pub(crate) use ovstorage_layer::{body_stream_from_file, io_error};

fn synthesize_file_etag(size: u64, mtime: Option<SystemTime>) -> String {
    ovstorage_layer::synthesize_file_etag(size, mtime)
}

#[cfg(test)]
mod content_checksum_tests {
    use super::*;

    fn parsing_with_sha256(header: &str) -> ResponseParsing {
        ResponseParsing {
            content_checksum_header: Some(header.to_string()),
            content_checksum_algorithm: Some(ChecksumAlgorithm::sha256()),
            ..ResponseParsing::default()
        }
    }

    /// Precomputed `sha256(b"abcd")`.
    const ABCD_SHA256_HEX: &str =
        "88d4266fd4e6338d13b845fcf289579d209c897823b9217da3e161936f031589";

    #[test]
    fn happy_path_streaming_sha256_passes_all_chunks_and_finalizes_clean() {
        let parsing = parsing_with_sha256("x-test-checksum");
        let headers = vec![("x-test-checksum".to_string(), ABCD_SHA256_HEX.to_string())];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"a");
        verifier.update(b"b");
        verifier.update(b"c");
        verifier.update(b"d");
        verifier.finalize().expect("matching sha256 should pass");
    }

    #[test]
    fn mismatch_returns_content_checksum_mismatch() {
        let parsing = parsing_with_sha256("x-test-checksum");
        let wrong_hex =
            "0000000000000000000000000000000000000000000000000000000000000000".to_string();
        let headers = vec![("x-test-checksum".to_string(), wrong_hex)];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"abcd");
        let err = verifier
            .finalize()
            .expect_err("wrong sha256 should fail to verify");
        assert_eq!(err.code(), ErrorCode::ContentChecksumMismatch);
    }

    #[test]
    fn unknown_algorithm_degrades_to_passthrough_no_error() {
        // `crc64nvme` is a recognised SPI token but no hasher is
        // wired — must degrade silently.
        let parsing = ResponseParsing {
            content_checksum_header: Some("x-test-checksum".to_string()),
            content_checksum_algorithm: Some(
                ChecksumAlgorithm::new("crc64nvme").expect("crc64nvme parses"),
            ),
            ..ResponseParsing::default()
        };
        let headers = vec![("x-test-checksum".to_string(), "anything".to_string())];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"some bytes");
        verifier
            .finalize()
            .expect("unknown algorithm => verifier must degrade silently");
    }

    #[test]
    fn no_header_in_response_skips_verification() {
        let parsing = parsing_with_sha256("x-test-checksum");
        let headers: Vec<(String, String)> = Vec::new();
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"anything goes");
        verifier
            .finalize()
            .expect("missing header => skip verification");
    }

    #[test]
    fn closed_range_skips_whole_object_checksum_verification() {
        let parsing = parsing_with_sha256("x-test-checksum");
        let headers = vec![
            ("x-test-checksum".to_string(), ABCD_SHA256_HEX.to_string()),
            ("content-range".to_string(), "bytes 0-1/4".to_string()),
        ];
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(1),
        };

        let mut verifier = verifier_for_streaming_response(&parsing, &headers, 206, Some(&range));
        verifier.update(b"ab");
        verifier
            .finalize()
            .expect("a whole-object checksum cannot reject a selected range");
    }

    #[test]
    fn streaming_bound_multi_chunk_sha256_correct() {
        // sha256("hello world") arriving in 6 chunks.
        let parsing = parsing_with_sha256("x-cs");
        let expected_hex = "b94d27b9934d3e08a52e52d7da7dabfac484efe37a5380ee9088f7ace2efcde9";
        let headers = vec![("x-cs".to_string(), expected_hex.to_string())];
        let mut verifier = verifier_for_response(&parsing, &headers);
        for chunk in [
            b"hel".as_ref(),
            b"lo".as_ref(),
            b" ".as_ref(),
            b"wo".as_ref(),
            b"rl".as_ref(),
            b"d".as_ref(),
        ] {
            verifier.update(chunk);
        }
        verifier.finalize().expect("multi-chunk sha256 must match");
    }

    #[test]
    fn parse_checksum_value_accepts_hex() {
        let parsed = parse_checksum_value(ABCD_SHA256_HEX, 32).unwrap();
        assert_eq!(parsed.len(), 32);
        assert_eq!(parsed[0], 0x88);
    }

    #[test]
    fn parse_checksum_value_accepts_base64() {
        assert_eq!(parse_checksum_value("aGVsbG8=", 5).unwrap(), b"hello");
    }

    #[test]
    fn parse_checksum_value_strips_etag_quotes_via_trim() {
        let quoted = format!("\"{ABCD_SHA256_HEX}\"");
        let parsed = parse_checksum_value(&quoted, 32).unwrap();
        assert_eq!(parsed.len(), 32);
    }

    #[test]
    fn parse_checksum_value_rejects_garbage() {
        assert!(parse_checksum_value("not-a-real-hash", 32).is_none());
    }

    #[test]
    fn buffered_redirect_path_propagates_checksum_mismatch() {
        // Same verifier as `follow_read_redirect`, no HTTP.
        let parsing = parsing_with_sha256("x-cs");
        let headers = vec![(
            "x-cs".to_string(),
            "0000000000000000000000000000000000000000000000000000000000000000".to_string(),
        )];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"actual body bytes");
        let err = verifier.finalize().unwrap_err();
        assert_eq!(err.code(), ErrorCode::ContentChecksumMismatch);
    }

    fn parsing_with(algorithm: ChecksumAlgorithm, header: &str) -> ResponseParsing {
        ResponseParsing {
            content_checksum_header: Some(header.to_string()),
            content_checksum_algorithm: Some(algorithm),
            ..ResponseParsing::default()
        }
    }

    fn b64(bytes: &[u8]) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::STANDARD.encode(bytes)
    }

    /// Precomputed `md5(b"abcd")`.
    const ABCD_MD5_HEX: &str = "e2fc714c4727ee9395f324cd2e7f331f";

    #[test]
    fn streaming_md5_passes_multi_chunk() {
        let expected_bytes = decode_hex(ABCD_MD5_HEX).unwrap();
        let parsing = parsing_with(ChecksumAlgorithm::md5(), "Content-MD5");
        let headers = vec![("Content-MD5".to_string(), b64(&expected_bytes))];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"a");
        verifier.update(b"b");
        verifier.update(b"c");
        verifier.update(b"d");
        verifier.finalize().expect("matching md5 should pass");
    }

    #[test]
    fn streaming_md5_mismatch_returns_content_checksum_mismatch() {
        let parsing = parsing_with(ChecksumAlgorithm::md5(), "Content-MD5");
        let headers = vec![("Content-MD5".to_string(), b64(&[0u8; 16]))];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"abcd");
        let err = verifier
            .finalize()
            .expect_err("wrong md5 should fail to verify");
        assert_eq!(err.code(), ErrorCode::ContentChecksumMismatch);
    }

    #[test]
    fn streaming_crc32c_passes_multi_chunk() {
        // Reference computed with the same crate the verifier uses.
        let expected_u32 = crc32c::crc32c(b"abcd");
        let expected_bytes = expected_u32.to_be_bytes();
        let parsing = parsing_with(ChecksumAlgorithm::crc32c(), "x-test-crc32c");
        let headers = vec![("x-test-crc32c".to_string(), b64(&expected_bytes))];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"a");
        verifier.update(b"b");
        verifier.update(b"c");
        verifier.update(b"d");
        verifier.finalize().expect("matching crc32c should pass");
    }

    #[test]
    fn streaming_crc32c_mismatch_returns_content_checksum_mismatch() {
        let parsing = parsing_with(ChecksumAlgorithm::crc32c(), "x-test-crc32c");
        let headers = vec![("x-test-crc32c".to_string(), b64(&[0u8; 4]))];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"abcd");
        let err = verifier
            .finalize()
            .expect_err("wrong crc32c should fail to verify");
        assert_eq!(err.code(), ErrorCode::ContentChecksumMismatch);
    }

    #[test]
    fn x_goog_hash_extractor_handles_repeated_headers() {
        let md5_b64 = b64(&decode_hex(ABCD_MD5_HEX).unwrap());
        let crc_b64 = b64(&crc32c::crc32c(b"abcd").to_be_bytes());
        let headers = vec![
            ("x-goog-hash".to_string(), format!("md5={md5_b64}")),
            ("x-goog-hash".to_string(), format!("crc32c={crc_b64}")),
        ];
        assert_eq!(
            extract_x_goog_hash(&headers, "md5").as_deref(),
            Some(md5_b64.as_str())
        );
        assert_eq!(
            extract_x_goog_hash(&headers, "crc32c").as_deref(),
            Some(crc_b64.as_str())
        );
        assert!(extract_x_goog_hash(&headers, "sha256").is_none());
    }

    #[test]
    fn x_goog_hash_extractor_handles_comma_separated_single_header() {
        let md5_b64 = b64(&decode_hex(ABCD_MD5_HEX).unwrap());
        let crc_b64 = b64(&crc32c::crc32c(b"abcd").to_be_bytes());
        // Trailing space after the comma — common HTTP style.
        let value = format!("crc32c={crc_b64}, md5={md5_b64}");
        let headers = vec![("X-Goog-Hash".to_string(), value)];
        assert_eq!(
            extract_x_goog_hash(&headers, "md5").as_deref(),
            Some(md5_b64.as_str())
        );
        assert_eq!(
            extract_x_goog_hash(&headers, "crc32c").as_deref(),
            Some(crc_b64.as_str())
        );
    }

    #[test]
    fn streaming_crc32c_via_x_goog_hash_multivalue() {
        let crc_b64 = b64(&crc32c::crc32c(b"abcd").to_be_bytes());
        let md5_b64 = b64(&decode_hex(ABCD_MD5_HEX).unwrap());
        let parsing = parsing_with(ChecksumAlgorithm::crc32c(), "x-goog-hash");
        let headers = vec![
            ("x-goog-hash".to_string(), format!("crc32c={crc_b64}")),
            ("x-goog-hash".to_string(), format!("md5={md5_b64}")),
        ];
        let mut verifier = verifier_for_response(&parsing, &headers);
        verifier.update(b"abcd");
        verifier
            .finalize()
            .expect("multi-value x-goog-hash crc32c must verify");
    }

    #[test]
    fn redirect_info_propagates_x_goog_hash_multi_value_into_checksums() {
        let crc_b64 = b64(&crc32c::crc32c(b"abcd").to_be_bytes());
        let md5_b64 = b64(&decode_hex(ABCD_MD5_HEX).unwrap());
        let mut parsing = ResponseParsing::default();
        parsing
            .checksum_headers
            .insert(ChecksumAlgorithm::crc32c(), "x-goog-hash".into());
        parsing
            .checksum_headers
            .insert(ChecksumAlgorithm::md5(), "x-goog-hash".into());
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![
                ("x-goog-hash".into(), format!("crc32c={crc_b64}")),
                ("x-goog-hash".into(), format!("md5={md5_b64}")),
            ],
            captured_body: Vec::new(),
        };
        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, true);
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::crc32c()),
            Some(crc_b64.as_bytes())
        );
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::md5()),
            Some(md5_b64.as_bytes())
        );
    }

    #[test]
    fn redirect_info_propagates_x_goog_hash_comma_separated_into_checksums() {
        let crc_b64 = b64(&crc32c::crc32c(b"abcd").to_be_bytes());
        let md5_b64 = b64(&decode_hex(ABCD_MD5_HEX).unwrap());
        let mut parsing = ResponseParsing::default();
        parsing
            .checksum_headers
            .insert(ChecksumAlgorithm::crc32c(), "x-goog-hash".into());
        parsing
            .checksum_headers
            .insert(ChecksumAlgorithm::md5(), "x-goog-hash".into());
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![(
                "x-goog-hash".into(),
                format!("crc32c={crc_b64}, md5={md5_b64}"),
            )],
            captured_body: Vec::new(),
        };
        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, true);
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::crc32c()),
            Some(crc_b64.as_bytes())
        );
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::md5()),
            Some(md5_b64.as_bytes())
        );
    }

    #[test]
    fn redirect_returns_only_whole_object_s3_digest_bytes() {
        let mut parsing = ResponseParsing {
            content_checksum_header: Some("x-amz-checksum-sha256".into()),
            content_checksum_algorithm: Some(ChecksumAlgorithm::sha256()),
            ..ResponseParsing::default()
        };
        parsing
            .checksum_headers
            .insert(ChecksumAlgorithm::sha256(), "x-amz-checksum-sha256".into());
        parsing
            .checksum_headers
            .insert(ChecksumAlgorithm::crc32c(), "x-amz-checksum-crc32c".into());
        let mut result = RedirectResult {
            status_code: 200,
            captured_headers: vec![
                ("x-amz-checksum-sha256".into(), b64(&[0x5a; 32])),
                ("x-amz-checksum-crc32c".into(), "AAAAAA==".into()),
            ],
            captured_body: Vec::new(),
        };
        let addr = Url::parse("mock://o").unwrap();
        let info = redirect_info_from_result(addr.clone(), &parsing, &result, true);
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::sha256()),
            Some([0x5a; 32].as_slice())
        );
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::crc32c()),
            Some([0; 4].as_slice())
        );

        result
            .captured_headers
            .push(("X-Amz-Checksum-Type".into(), "COMPOSITE".into()));
        let info = redirect_info_from_result(addr, &parsing, &result, true);
        assert!(info.checksums.is_empty());
        assert!(matches!(
            verifier_for_response(&parsing, &result.captured_headers),
            StreamingVerifier::Inactive
        ));
    }

    #[test]
    fn s3_checksum_with_part_count_skips_whole_object_verification() {
        let name = "x-amz-checksum-sha256";
        let headers = vec![(name.into(), format!("{}-2", b64(&[0x5a; 32])))];
        assert!(matches!(
            verifier_for_response(&parsing_with_sha256(name), &headers),
            StreamingVerifier::Inactive
        ));
    }

    #[test]
    fn redirect_info_extracts_declared_user_metadata_prefixes() {
        let parsing = ResponseParsing {
            user_metadata_header_prefixes: vec!["x-amz-meta-".into()],
            ..ResponseParsing::default()
        };
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![
                ("X-Amz-Meta-Author".into(), "ada".into()),
                ("x-amz-meta-project".into(), "ov".into()),
                ("x-amz-storage-class".into(), "STANDARD".into()),
            ],
            captured_body: Vec::new(),
        };

        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, true);
        let metadata = info.user_metadata.expect("user metadata");
        assert_eq!(metadata.get("author").map(String::as_str), Some("ada"));
        assert_eq!(metadata.get("project").map(String::as_str), Some("ov"));
        assert!(!metadata.contains_key("storage-class"));
    }

    #[test]
    fn redirect_info_normalizes_etag_and_declares_strength() {
        let parsing = ResponseParsing::default();
        for (wire_etag, expected_etag, expected_strength) in [
            (
                Some("\"strong-v1\""),
                Some("strong-v1"),
                EtagStrength::Strong,
            ),
            (Some("W/\"weak-v1\""), Some("weak-v1"), EtagStrength::Weak),
            (Some("bare-v1"), Some("bare-v1"), EtagStrength::Unspecified),
            (None, None, EtagStrength::Unspecified),
        ] {
            let result = RedirectResult {
                status_code: 200,
                captured_headers: wire_etag
                    .map(|etag| vec![("etag".into(), etag.into())])
                    .unwrap_or_default(),
                captured_body: Vec::new(),
            };

            let info = redirect_info_from_result(
                Url::parse("mock://o").unwrap(),
                &parsing,
                &result,
                false,
            );

            assert_eq!(info.etag.as_deref(), expected_etag);
            assert_eq!(info.etag_strength, expected_strength);
        }
    }

    #[test]
    fn redirect_info_keeps_custom_validator_headers_untrusted_and_opaque() {
        let parsing = ResponseParsing {
            etag_header: Some("x-object-version".into()),
            ..ResponseParsing::default()
        };
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![("x-object-version".into(), "W/\"opaque-v1\"".into())],
            captured_body: Vec::new(),
        };

        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, false);

        assert_eq!(info.etag.as_deref(), Some("W/\"opaque-v1\""));
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
    }

    #[test]
    fn redirect_info_preserves_declared_custom_validator_strength() {
        let parsing = ResponseParsing {
            etag_header: Some("x-goog-generation".into()),
            etag_strength: EtagStrength::Strong,
            ..ResponseParsing::default()
        };
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![("x-goog-generation".into(), "1600000000000001".into())],
            captured_body: Vec::new(),
        };

        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, false);

        assert_eq!(info.etag.as_deref(), Some("1600000000000001"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
    }

    #[test]
    fn redirect_info_uses_content_range_total_for_partial_response_size() {
        let parsing = ResponseParsing {
            size_header: Some("content-length".into()),
            ..ResponseParsing::default()
        };
        let result = RedirectResult {
            status_code: 206,
            captured_headers: vec![
                ("content-length".into(), "10".into()),
                ("content-range".into(), "bytes 100-109/1000".into()),
            ],
            captured_body: Vec::new(),
        };

        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, false);

        assert_eq!(info.size, Some(1000));
    }

    #[test]
    fn header_only_chunked_response_has_unknown_size() {
        let parsing = ResponseParsing {
            size_header: Some("content-length".into()),
            ..ResponseParsing::default()
        };
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![("transfer-encoding".into(), "chunked".into())],
            captured_body: Vec::new(),
        };

        let info =
            redirect_info_from_result(Url::parse("mock://o").unwrap(), &parsing, &result, false);

        assert_eq!(info.size, None);
    }

    #[test]
    fn redirected_read_preserves_standard_modification_times() {
        let expected = UNIX_EPOCH + std::time::Duration::from_secs(784_111_777);
        for (format, value) in [
            (MtimeFormat::Rfc1123, "Sun, 06 Nov 1994 08:49:37 GMT"),
            (MtimeFormat::Iso8601, "1994-11-06T08:49:37Z"),
            (MtimeFormat::UnixSeconds, "784111777"),
        ] {
            let parsing = ResponseParsing {
                mtime_header: Some("last-modified".into()),
                mtime_format: format,
                ..ResponseParsing::default()
            };
            let mut headers = HeaderMap::new();
            headers.insert(
                reqwest::header::LAST_MODIFIED,
                reqwest::header::HeaderValue::from_static(value),
            );
            let result = RedirectResult {
                status_code: 200,
                captured_headers: response_headers(&headers),
                captured_body: Vec::new(),
            };

            let info = redirect_info_from_result(
                Url::parse("mock://object").unwrap(),
                &parsing,
                &result,
                false,
            );

            assert_eq!(info.mtime, Some(expected), "{format:?}");
        }
    }
}

#[cfg(test)]
mod userbytes_length_enforcement_tests {
    use super::*;

    fn ok_chunk(s: &[u8]) -> Result<Vec<u8>> {
        Ok(s.to_vec())
    }

    /// An atomic content replacement must never carry the setuid/setgid/
    /// sticky bits of a pre-existing (possibly attacker-pre-seeded) destination
    /// onto the freshly downloaded content.
    #[cfg(unix)]
    #[test]
    fn atomic_write_strips_setuid_from_preexisting_destination() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("target");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o4755)).unwrap();

        let chunks = vec![ok_chunk(b"new content")];
        let stream = BodyStream::from_iter(chunks.into_iter());
        write_streamed_file_atomically(&path, stream).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o7000,
            0,
            "the replacement must not be setuid/setgid/sticky (mode {mode:o})"
        );
        assert_eq!(mode & 0o777, 0o755, "rwx permission bits are preserved");
        assert_eq!(std::fs::read(&path).unwrap(), b"new content");
    }

    fn carry_source(chunks: Vec<Result<Vec<u8>>>) -> Arc<Mutex<CarrySource>> {
        Arc::new(Mutex::new(CarrySource {
            stream: BodyStream::from_iter(chunks.into_iter()),
            carry: bytes::Bytes::new(),
            consumed: 0,
            error: None,
        }))
    }

    #[tokio::test]
    async fn eof_probe_skips_empty_chunks_and_rejects_later_surplus() {
        let source = carry_source(vec![ok_chunk(b""), ok_chunk(b"surplus")]);
        let error = ensure_carry_source_eof(source, "surplus")
            .await
            .expect_err("a zero-length chunk is not EOF");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn eof_probe_surfaces_terminal_source_error_after_empty_chunk() {
        let expected = Error::new(ErrorCode::PermissionDenied, "source failed");
        let source = carry_source(vec![ok_chunk(b""), Err(expected.clone())]);
        let error = ensure_carry_source_eof(source, "surplus")
            .await
            .expect_err("a terminal source error must not become clean EOF");
        assert_eq!(error, expected);
    }

    #[tokio::test]
    async fn eof_probe_accepts_empty_chunks_followed_by_true_eof() {
        let source = carry_source(vec![ok_chunk(b""), ok_chunk(b"")]);
        ensure_carry_source_eof(source, "surplus")
            .await
            .expect("only true EOF completes the probe");
    }

    /// Drain one `carry_part_stream` part fully into a byte vector.
    fn drain_part(source: &Arc<Mutex<CarrySource>>, len: u64) -> Result<Vec<u8>> {
        let mut part = carry_part_stream(Arc::clone(source), len);
        let mut out = Vec::new();
        while let Some(item) = part.next_chunk() {
            out.extend_from_slice(&item?);
        }
        Ok(out)
    }

    #[test]
    fn carry_part_short_eof_returns_invalid_argument() {
        let source = carry_source(vec![ok_chunk(b"hi")]);
        let err = drain_part(&source, 10)
            .expect_err("short stream must error rather than return less than the part length");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn carry_part_exact_boundary_chunks_return_full_part() {
        // Chunks align exactly to the part boundary: no split, no carry.
        let source = carry_source(vec![ok_chunk(b"abc"), ok_chunk(b"de")]);
        assert_eq!(drain_part(&source, 5).expect("aligned part"), b"abcde");
    }

    #[test]
    fn carry_part_exact_boundary_splits_across_two_parts() {
        // Two chunks, each exactly one part: the second part draws a fresh
        // chunk with no carry involved.
        let source = carry_source(vec![ok_chunk(b"abc"), ok_chunk(b"def")]);
        assert_eq!(drain_part(&source, 3).expect("part 0"), b"abc");
        assert_eq!(drain_part(&source, 3).expect("part 1"), b"def");
    }

    #[test]
    fn carry_part_splits_straddling_chunk_and_carries_remainder() {
        // A single chunk straddles the boundary between two 3-byte parts: the
        // head finishes part 0 and the tail is carried into part 1 (the old
        // per-part `read_n_from_stream` rejected this as `Internal`).
        let source = carry_source(vec![ok_chunk(b"abcdef")]);
        assert_eq!(drain_part(&source, 3).expect("part 0"), b"abc");
        assert_eq!(drain_part(&source, 3).expect("part 1"), b"def");
    }

    #[test]
    fn carry_part_carry_larger_than_next_part_is_split_again() {
        // One big chunk spans three small parts: the carry itself straddles
        // each subsequent boundary and is re-split.
        let source = carry_source(vec![ok_chunk(b"aabbcc")]);
        assert_eq!(drain_part(&source, 2).expect("part 0"), b"aa");
        assert_eq!(drain_part(&source, 2).expect("part 1"), b"bb");
        assert_eq!(drain_part(&source, 2).expect("part 2"), b"cc");
    }
}

#[cfg(test)]
pub(super) fn redirect_to(url: String) -> ReadRedirect {
    let physical_url_prefix = url.clone();
    ReadRedirect {
        request: HttpRequest {
            method: "GET".into(),
            url,
            headers: Vec::new(),
        },
        response_parsing: ResponseParsing::default(),
        expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
        scope: RedirectScope {
            physical_url_prefix,
            operations: AccessOps {
                read: true,
                ..Default::default()
            },
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            credential: RedirectCredential::None,
        },
        audit_id: String::new(),
        policy_epoch: 0,
    }
}

#[cfg(test)]
fn redirect_with_identity(url: String, etag: &str) -> ReadRedirect {
    let mut redirect = redirect_to(url);
    redirect.response_parsing.declared_etag = Some(etag.into());
    redirect.response_parsing.etag_strength = EtagStrength::Strong;
    redirect
}

#[cfg(test)]
mod range_injection_tests {
    use super::*;
    use ovstorage_plugin_test::{
        CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer, request_target,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn direct_transport() -> RedirectTransport {
        RedirectTransport::new(None).expect("direct redirect transport")
    }

    #[test]
    fn declared_etag_reports_identity_with_declared_strength() {
        let result = RedirectResult {
            status_code: 200,
            captured_headers: vec![("ETag".into(), "\"cloud-tag\"".into())],
            captured_body: Vec::new(),
        };
        for etag_header in [None, Some("etag".into())] {
            for strength in [
                EtagStrength::Unspecified,
                EtagStrength::Strong,
                EtagStrength::Weak,
            ] {
                for declared in ["identity-1", "  identity-1  ", "  \"identity-1\"  ", " \t "] {
                    let parsing = ResponseParsing {
                        declared_etag: Some(declared.into()),
                        etag_strength: strength,
                        etag_header: etag_header.clone(),
                        ..ResponseParsing::default()
                    };
                    let info = redirect_info_from_result(
                        Url::parse("mock://object").unwrap(),
                        &parsing,
                        &result,
                        false,
                    );
                    assert_eq!(info.etag.as_deref(), Some(declared));
                    assert_eq!(info.etag_strength, strength);
                }
            }
        }
    }

    #[test]
    fn declared_etag_strong_pin_takes_precedence_over_wire_header() {
        let headers = vec![("ETag".into(), "\"cloud-tag\"".into())];
        for etag_header in [None, Some("etag".into()), Some("x-validator".into())] {
            for declared in ["identity-1", "  identity-1  ", "\"identity-1\"", " \t "] {
                let parsing = ResponseParsing {
                    declared_etag: Some(declared.into()),
                    etag_strength: EtagStrength::Strong,
                    etag_header: etag_header.clone(),
                    ..ResponseParsing::default()
                };
                validate_redirect_read_pin(&parsing, &headers, None).unwrap();
                for pin in [
                    "identity-1",
                    "  identity-1  ",
                    "\"identity-1\"",
                    " \t ",
                    "cloud-tag",
                ] {
                    let result = validate_redirect_read_pin(&parsing, &headers, Some(pin));
                    if pin == declared {
                        result.expect("the exact declared identity satisfies the pin");
                    } else {
                        let error = result.expect_err("only the exact declared identity matches");
                        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
                        assert_eq!(
                            error.message(),
                            "redirect declared validator does not match the read pin"
                        );
                        assert_eq!(
                            error.context(),
                            Some(&ErrorContext::Identity {
                                new_etag: Some(declared.into()),
                            })
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn declared_etag_non_strong_pin_bypasses_wire_header() {
        for strength in [EtagStrength::Unspecified, EtagStrength::Weak] {
            let parsing = ResponseParsing {
                declared_etag: Some("identity-1".into()),
                etag_strength: strength,
                etag_header: Some("etag".into()),
                ..ResponseParsing::default()
            };
            let headers = vec![("ETag".into(), "\"cloud-tag\"".into())];
            validate_redirect_read_pin(&parsing, &headers, Some("another-identity")).unwrap();
        }
    }

    #[test]
    fn declared_etag_empty_falls_back_to_header_identity_and_pin() {
        for declared in [None, Some("")] {
            let parsing = ResponseParsing {
                declared_etag: declared.map(String::from),
                etag_header: Some("etag".into()),
                ..ResponseParsing::default()
            };
            let result = RedirectResult {
                status_code: 200,
                captured_headers: vec![("ETag".into(), "\"cloud-tag\"".into())],
                captured_body: Vec::new(),
            };
            let info = redirect_info_from_result(
                Url::parse("mock://object").unwrap(),
                &parsing,
                &result,
                false,
            );
            assert_eq!(info.etag.as_deref(), Some("cloud-tag"));
            assert_eq!(info.etag_strength, EtagStrength::Strong);
            validate_redirect_read_pin(&parsing, &result.captured_headers, Some("cloud-tag"))
                .unwrap();
            let error =
                validate_redirect_read_pin(&parsing, &result.captured_headers, Some("identity-1"))
                    .unwrap_err();
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        }
    }

    #[tokio::test]
    async fn declared_etag_file_stream_reports_identity_and_strength() {
        use futures::StreamExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("object");
        std::fs::write(&path, b"file bytes").unwrap();
        let mut redirect = redirect_to(Url::from_file_path(&path).unwrap().to_string());
        redirect.response_parsing.etag_header = Some("x-validator".into());
        for strength in [
            EtagStrength::Strong,
            EtagStrength::Unspecified,
            EtagStrength::Weak,
        ] {
            for declared in [
                Some("identity-1"),
                Some("  identity-1  "),
                Some("\"identity-1\""),
                Some(" \t "),
                Some(""),
                None,
            ] {
                redirect.response_parsing.declared_etag = declared.map(String::from);
                redirect.response_parsing.etag_strength = strength;
                let declared = declared.filter(|value| !value.is_empty());
                for pin in [None, declared, Some("identity-1"), Some("other")] {
                    let result = follow_read_redirect_streaming_with_transport(
                        &direct_transport(),
                        Url::parse("mock://object").unwrap(),
                        &redirect,
                        pin,
                        None,
                        &retry::RetryConfig::NONE,
                        None,
                    )
                    .await;
                    if declared.is_some()
                        && strength == EtagStrength::Strong
                        && pin.is_some()
                        && pin != declared
                    {
                        let error = result.err().expect("a mismatched Strong pin must fail");
                        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
                        assert_eq!(
                            error.context(),
                            Some(&ErrorContext::Identity {
                                new_etag: declared.map(String::from),
                            })
                        );
                        continue;
                    }
                    let mut result = result.unwrap();
                    if declared.is_none() {
                        let metadata = std::fs::metadata(&path).unwrap();
                        assert_eq!(
                            result.info.etag,
                            Some(synthesize_file_etag(
                                metadata.len(),
                                metadata.modified().ok()
                            ))
                        );
                        assert_eq!(result.info.etag_strength, EtagStrength::Weak);
                    } else {
                        assert_eq!(result.info.etag.as_deref(), declared);
                        assert_eq!(result.info.etag_strength, strength);
                    }
                    let mut body = Vec::new();
                    while let Some(chunk) = result.stream.next().await {
                        body.extend_from_slice(&chunk.unwrap());
                    }
                    assert_eq!(body, b"file bytes");
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn declared_etag_stream_identity_preserves_http_resume_if_match() {
        use futures::StreamExt;
        use ovstorage_plugin_test::request_has_header;

        let identity = "  \"identity-1\"  ";
        for etag_header in ["etag", "x-version"] {
            let origin = ScriptedHttpServer::spawn_sequence(vec![
                Some(
                    CannedHttpResponse::new("200 OK", "0123456789")
                        .with_header("ETag", "\"cloud-tag\"")
                        .with_header("x-version", "resume-version")
                        .truncate_body_after(5),
                ),
                Some(
                    CannedHttpResponse::new("206 Partial Content", "56789")
                        .with_header("Content-Range", "bytes 5-9/10")
                        .with_header("ETag", "\"cloud-tag\"")
                        .with_header("x-version", "resume-version"),
                ),
            ]);
            let mut redirect = redirect_to(format!("{}/object", origin.endpoint()));
            redirect.response_parsing = ResponseParsing {
                declared_etag: Some(identity.into()),
                etag_strength: EtagStrength::Strong,
                etag_header: Some(etag_header.into()),
                ..ResponseParsing::default()
            };
            let retry_cfg = retry::RetryConfig {
                initial_delay_ms: 1,
                max_delay_ms: 5,
                max_attempts: 3,
            };
            let mut result = follow_read_redirect_streaming_with_transport(
                &direct_transport(),
                Url::parse("mock://object").unwrap(),
                &redirect,
                Some(identity),
                None,
                &retry_cfg,
                None,
            )
            .await
            .expect("the declared identity satisfies the pin");
            assert_eq!(result.info.etag.as_deref(), Some(identity));
            assert_eq!(result.info.etag_strength, EtagStrength::Strong);
            let body = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                let mut body = Vec::new();
                while let Some(chunk) = result.stream.next().await {
                    body.extend_from_slice(&chunk.expect("resume succeeds"));
                }
                body
            })
            .await
            .expect("stream completes within 5 seconds");
            assert_eq!(body, b"0123456789");
            let requests = origin.requests();
            assert_eq!(requests.len(), 2, "exactly one resume");
            assert!(request_has_header(&requests[1], "range", "bytes=5-"));
            assert!(request_has_header(
                &requests[1],
                "if-match",
                "\"cloud-tag\""
            ));
            assert!(!request_has_header(
                &requests[0],
                "if-match",
                "\"identity-1\""
            ));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cache_transport_flips_only_the_built_read_request() {
        use futures::StreamExt;

        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
            "200 OK", "cached",
        )))
        .inject_header("X-Cache-Status", "HIT")
        .inject_header("Via", "ucc-test");
        let cache = ContentCache::parse(proxy.endpoint(), true).expect("cache config");
        let transport = RedirectTransport::new(Some(cache)).expect("cache transport");
        let redirect =
            redirect_to("https://origin.example/object?X-Amz-Signature=preserved".to_string());
        let original_request = redirect.request.clone();

        let StreamedReadRedirect { mut stream, .. } =
            follow_read_redirect_streaming_with_transport(
                &transport,
                url::Url::parse("s3://bucket/object").unwrap(),
                &redirect,
                None,
                None,
                &retry::RetryConfig::NONE,
                None,
            )
            .await
            .expect("cache-routed read headers");
        let mut body = Vec::new();
        while let Some(frame) = stream.next().await {
            body.extend_from_slice(&frame.expect("cache-routed body"));
        }

        assert_eq!(body, b"cached");
        assert_eq!(redirect.request, original_request);
        assert_eq!(proxy.hits(), 1);
        assert_eq!(
            request_target(&proxy.requests()[0]),
            Some("http://origin.example/object?X-Amz-Signature=preserved")
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cache_transport_keeps_write_redirects_direct() {
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
            "500 Internal Server Error",
            "proxy must not receive writes",
        )));
        let cache = ContentCache::parse(proxy.endpoint(), true).expect("cache config");
        let transport = RedirectTransport::new(Some(cache)).expect("cache transport");
        let request = HttpRequest {
            method: "PUT".into(),
            url: format!("{}/object", origin.endpoint()),
            headers: Vec::new(),
        };

        let result = execute_reqwest_redirect(&transport, &request, b"payload", 0)
            .await
            .expect("direct write");

        assert_eq!(result.status_code, 200);
        assert_eq!(origin.hits(), 1);
        assert_eq!(proxy.hits(), 0);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn metadata_cache_policy_is_applied_only_to_the_transmit_request() {
        use ovstorage_plugin_test::request_has_header;

        let proxy =
            ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new("200 OK", "")));
        let cache = ContentCache::parse(proxy.endpoint(), true).unwrap();
        let transport = RedirectTransport::new(Some(cache)).unwrap();
        let origin = url::Url::parse("https://origin.example/metadata?sig=kept").unwrap();
        let request = transport
            .request(reqwest::Method::GET, origin.as_str())
            .build()
            .unwrap();

        transport
            .send(request, RequestClass::Metadata, false)
            .await
            .unwrap();

        assert_eq!(origin.as_str(), "https://origin.example/metadata?sig=kept");
        let requests = proxy.requests();
        assert_eq!(
            request_target(&requests[0]),
            Some("http://origin.example/metadata?sig=kept")
        );
        assert!(
            request_has_header(&requests[0], "cache-control", "no-cache, no-store"),
            "{}",
            requests[0]
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_3xx_from_the_origin_is_unsupported_and_never_retried() {
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("301 Moved Permanently", "").with_header(
                "Location",
                "https://bucket.s3.eu-west-1.amazonaws.com/object?X-Amz-Signature=other",
            ),
        );
        let redirect = redirect_to(format!("{}/object", origin.endpoint()));
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };

        let error = follow_read_redirect_streaming_with_transport(
            &direct_transport(),
            url::Url::parse("s3://bucket/object").unwrap(),
            &redirect,
            None,
            None,
            &retry_cfg,
            None,
        )
        .await
        .err()
        .expect("a 3xx must be neither followed nor retried");

        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert!(
            error
                .message()
                .contains("bucket.s3.eu-west-1.amazonaws.com"),
            "the Location host must be named: {}",
            error.message()
        );
        assert!(
            !error.message().contains("X-Amz-Signature"),
            "the Location query must not leak: {}",
            error.message()
        );
        assert_eq!(origin.hits(), 1, "a 3xx is terminal, not a retry trigger");
    }

    #[test]
    fn redirect_412_reports_precondition_failed_with_identity_context() {
        for (wire_etag, expected) in [
            (Some("\"new\""), Some("new")),
            (Some("W/\"new\""), Some("new")),
            (None, None),
        ] {
            let headers = wire_etag
                .map(|value| vec![("ETag".into(), value.into())])
                .unwrap_or_default();
            let error = map_redirect_read_status(412, &headers, b"");
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Identity {
                    new_etag: expected.map(str::to_owned),
                })
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initial_redirect_412_is_precondition_failed_with_or_without_if_match() {
        for if_match in [None, Some("\"old\"")] {
            let origin = ScriptedHttpServer::spawn(
                CannedHttpResponse::new("412 Precondition Failed", "")
                    .with_header("ETag", "W/\"new\""),
            );
            let mut redirect = redirect_to(format!("{}/object", origin.endpoint()));
            if let Some(etag) = if_match {
                redirect
                    .request
                    .headers
                    .push(("If-Match".into(), etag.into()));
            }
            let error = follow_read_redirect_streaming_with_transport(
                &direct_transport(),
                url::Url::parse("s3://bucket/object").unwrap(),
                &redirect,
                if_match,
                None,
                &retry::RetryConfig {
                    initial_delay_ms: 1,
                    max_delay_ms: 5,
                    max_attempts: 3,
                },
                None,
            )
            .await
            .err()
            .expect("a refused precondition must fail before yielding a stream");
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                error.context(),
                Some(&ErrorContext::Identity {
                    new_etag: Some("new".into()),
                })
            );
            assert_eq!(origin.hits(), 1, "a refused precondition is terminal");
        }
    }

    #[test]
    fn a_3xx_without_a_location_host_is_still_unsupported() {
        let relative = vec![("location".to_string(), "/elsewhere".to_string())];
        for headers in [Vec::new(), relative] {
            let error = map_redirect_read_status(302, &headers, b"");
            assert_eq!(error.code(), ErrorCode::Unsupported);
            assert!(error.message().contains("HTTP 302"), "{}", error.message());
        }
    }

    fn s3_error(code: &str) -> Vec<u8> {
        format!("<Error><Code>{code}</Code><Message>m</Message></Error>").into_bytes()
    }

    #[test]
    fn a_failed_read_keeps_the_provider_code_as_a_distinct_terminal_error() {
        let cases = [
            (403, "AccessDenied", ErrorCode::PermissionDenied),
            (403, "InvalidAccessKeyId", ErrorCode::AuthRequired),
            (403, "SignatureDoesNotMatch", ErrorCode::AuthRequired),
            (400, "InvalidToken", ErrorCode::AuthRequired),
            (400, "ExpiredToken", ErrorCode::CredentialExpired),
            (400, "TokenRefreshRequired", ErrorCode::CredentialExpired),
            (400, "InvalidArgument", ErrorCode::InvalidArgument),
            (
                400,
                "AuthorizationHeaderMalformed",
                ErrorCode::InvalidArgument,
            ),
        ];
        for (status, provider_code, expected) in cases {
            let error = map_redirect_read_status(status, &[], &s3_error(provider_code));
            assert_eq!(error.code(), expected, "{provider_code}");
            assert!(
                !error.code().retryable(),
                "{provider_code} must be terminal"
            );
            assert_eq!(
                error.message(),
                format!("redirect read returned HTTP {status}: {provider_code}")
            );
        }
        let rejected = map_redirect_read_status(403, &[], &s3_error("InvalidAccessKeyId"));
        assert!(
            matches!(
                rejected.context(),
                Some(ErrorContext::Auth { reason: Some(reason), .. }) if reason == "credential_rejected"
            ),
            "{rejected:?}"
        );
    }

    #[test]
    fn every_permanent_4xx_is_terminal() {
        let cases = [
            (405, ErrorCode::Unsupported),
            (409, ErrorCode::Conflict),
            (411, ErrorCode::InvalidArgument),
            (413, ErrorCode::InvalidArgument),
            (422, ErrorCode::InvalidArgument),
            (423, ErrorCode::Locked),
            (451, ErrorCode::InvalidArgument),
        ];
        for (status, expected) in cases {
            let error = map_redirect_read_status(status, &[], b"");
            assert_eq!(error.code(), expected, "HTTP {status}");
            assert!(!error.code().retryable(), "HTTP {status} must be terminal");
        }
    }

    #[test]
    fn unknown_redirect_status_uses_the_shared_http_mapper() {
        assert_eq!(
            map_redirect_read_status(418, &[], b"").code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            map_redirect_read_status(600, &[], b"").code(),
            ErrorCode::Transient
        );
    }

    #[test]
    fn a_failed_read_without_a_provider_code_is_classified_by_status() {
        assert_eq!(
            map_redirect_read_status(403, &[], b"").code(),
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            map_redirect_read_status(400, &[], b"").code(),
            ErrorCode::InvalidArgument
        );
        let timeout = map_redirect_read_status(400, &[], &s3_error("RequestTimeout"));
        assert_eq!(timeout.code(), ErrorCode::Transient);
        assert_eq!(
            map_redirect_read_status(503, &[], &s3_error("SlowDown")).code(),
            ErrorCode::ResourceExhausted
        );
        let page = b"<html><body>proxy error</body></html>";
        let error = map_redirect_read_status(403, &[], page);
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(
            error.message(),
            format!(
                "redirect read returned HTTP 403: no provider error code; {} byte body suppressed",
                page.len()
            )
        );
    }

    #[test]
    fn a_failed_read_never_echoes_the_provider_body() {
        let body = b"<Error><Code>SignatureDoesNotMatch</Code>\
            <AWSAccessKeyId>AKIAEXAMPLESECRETID</AWSAccessKeyId>\
            <StringToSign>AWS4-HMAC-SHA256 secret-derived</StringToSign></Error>";
        let error = map_redirect_read_status(403, &[], body);
        assert_eq!(error.code(), ErrorCode::AuthRequired);
        for leaked in ["AKIAEXAMPLESECRETID", "StringToSign", "secret-derived"] {
            assert!(!error.message().contains(leaked), "{}", error.message());
        }
    }

    fn fast_latch_policy(threshold: u32) -> DeadProxyPolicy {
        DeadProxyPolicy {
            threshold,
            window: std::time::Duration::from_millis(500),
            cooldown: std::time::Duration::from_millis(100),
        }
    }

    /// What [`DeadProxyLatch::admit`] answered a new follow, with any probe
    /// slot handed straight back.
    #[derive(Debug, PartialEq)]
    enum Admission {
        Closed,
        Probe,
        Refused,
    }

    fn admission(latch: &Arc<DeadProxyLatch>, proxy: &url::Url) -> Admission {
        match latch.admit(proxy) {
            Ok(None) => Admission::Closed,
            Ok(Some(_)) => Admission::Probe,
            Err(_) => Admission::Refused,
        }
    }

    #[test]
    fn dead_proxy_latch_trips_at_the_threshold_cools_down_and_resets_on_success() {
        let proxy = url::Url::parse("http://cache.example:8080/").unwrap();
        let latch = Arc::new(DeadProxyLatch::new(fast_latch_policy(2)));

        latch.record_failure(&proxy);
        assert_eq!(
            admission(&latch, &proxy),
            Admission::Closed,
            "one failure is not an outage"
        );
        latch.record_failure(&proxy);
        let refusal = latch
            .admit(&proxy)
            .err()
            .expect("the second failure trips the latch");
        assert_eq!(refusal.code(), ErrorCode::Transient);
        assert!(
            refusal.message().contains("cache.example:8080"),
            "{}",
            refusal.message()
        );

        // The cool-down elapses: the next follow may probe...
        std::thread::sleep(std::time::Duration::from_millis(120));
        assert_eq!(
            admission(&latch, &proxy),
            Admission::Probe,
            "half-open after the cool-down"
        );
        // ...and a failing probe re-arms the latch at once, without a fresh
        // run of `threshold` failures.
        latch.record_failure(&proxy);
        assert_eq!(
            admission(&latch, &proxy),
            Admission::Refused,
            "a failed probe re-trips immediately"
        );

        // Any response resets everything, the failure count included.
        latch.record_success(&proxy);
        assert_eq!(admission(&latch, &proxy), Admission::Closed);
        latch.record_failure(&proxy);
        assert_eq!(
            admission(&latch, &proxy),
            Admission::Closed,
            "the failure count restarted from zero"
        );
    }

    #[test]
    fn dead_proxy_latch_forgets_failures_outside_the_window() {
        let proxy = url::Url::parse("http://cache.example:8080/").unwrap();
        let latch = Arc::new(DeadProxyLatch::new(DeadProxyPolicy {
            threshold: 2,
            window: std::time::Duration::from_millis(50),
            cooldown: std::time::Duration::from_secs(60),
        }));

        latch.record_failure(&proxy);
        std::thread::sleep(std::time::Duration::from_millis(80));
        latch.record_failure(&proxy);
        assert_eq!(
            admission(&latch, &proxy),
            Admission::Closed,
            "two failures 80 ms apart under a 50 ms window are unrelated"
        );
        latch.record_failure(&proxy);
        assert_eq!(
            admission(&latch, &proxy),
            Admission::Refused,
            "two failures inside the window trip it"
        );
    }

    #[test]
    fn a_half_open_latch_admits_one_probe_at_a_time() {
        let proxy = url::Url::parse("http://cache.example:8080/").unwrap();
        let latch = Arc::new(DeadProxyLatch::new(fast_latch_policy(1)));
        latch.record_failure(&proxy);
        std::thread::sleep(std::time::Duration::from_millis(120));

        let probe = latch
            .admit(&proxy)
            .ok()
            .flatten()
            .expect("the first follow after the cool-down probes");
        let refused = latch
            .admit(&proxy)
            .err()
            .expect("a second follow fails fast while the probe is out");
        assert_eq!(refused.code(), ErrorCode::Transient);
        assert!(
            refused.message().contains("failing fast")
                && refused.message().contains("cache.example:8080"),
            "the same refusal as an open latch: {}",
            refused.message()
        );

        // A probe that ends without a verdict hands its slot back, and the
        // next follow probes instead.
        drop(probe);
        let probe = latch
            .admit(&proxy)
            .ok()
            .flatten()
            .expect("a released slot is claimed again");
        // A slot from an earlier probe cannot release this one's claim.
        latch.release_probe(probe.id.wrapping_sub(1));
        assert_eq!(admission(&latch, &proxy), Admission::Refused);

        // The probe's response closes the latch for everyone.
        latch.record_success(&proxy);
        drop(probe);
        assert_eq!(admission(&latch, &proxy), Admission::Closed);
    }

    /// A probe that fails re-opens a whole cool-down, even when the failures
    /// that tripped the latch have aged out of the window: a tripped latch
    /// counts nothing until a response closes it.
    #[test]
    fn a_failed_probe_reopens_a_full_cool_down() {
        let proxy = url::Url::parse("http://cache.example:8080/").unwrap();
        let cooldown = std::time::Duration::from_secs(60);
        let latch = Arc::new(DeadProxyLatch::new(DeadProxyPolicy {
            threshold: 2,
            window: std::time::Duration::from_millis(50),
            cooldown,
        }));
        latch.record_failure(&proxy);
        latch.record_failure(&proxy);
        // Past the window, and the cool-down ended without waiting it out.
        std::thread::sleep(std::time::Duration::from_millis(80));
        latch.lock().open_until = Some(Instant::now());
        let probe = latch
            .admit(&proxy)
            .ok()
            .flatten()
            .expect("half-open after the cool-down");

        let before = Instant::now();
        latch.record_failure(&proxy);
        let until = latch.lock().open_until.expect("the failed probe re-opens");
        assert!(until >= before + cooldown, "a full cool-down");
        assert_eq!(latch.lock().probe, None, "the verdict ends the probe");
        let refused = latch
            .admit(&proxy)
            .err()
            .expect("the re-opened latch refuses");
        assert!(
            refused.message().contains("for another"),
            "an open cool-down, not a wait on a probe: {}",
            refused.message()
        );
        // The finished probe's slot is spent; dropping it changes nothing.
        drop(probe);
        assert_eq!(admission(&latch, &proxy), Admission::Refused);
    }

    /// The window only groups a closed latch's failures into one outage. A
    /// failure past it while the latch is open continues that outage, so the
    /// count the refusal reports keeps growing instead of starting over.
    #[test]
    fn an_open_latch_keeps_counting_failures_past_the_window() {
        let proxy = url::Url::parse("http://cache.example:8080/").unwrap();
        let latch = Arc::new(DeadProxyLatch::new(DeadProxyPolicy {
            threshold: 2,
            window: std::time::Duration::from_millis(50),
            cooldown: std::time::Duration::from_secs(60),
        }));
        latch.record_failure(&proxy);
        latch.record_failure(&proxy);
        std::thread::sleep(std::time::Duration::from_millis(80));
        latch.record_failure(&proxy);

        assert_eq!(latch.lock().consecutive_failures, 3);
        let refused = latch.admit(&proxy).err().expect("still open");
        assert!(
            refused.message().contains("(3 consecutive"),
            "the refusal reports the whole outage: {}",
            refused.message()
        );
    }

    async fn follow_once(
        transport: &RedirectTransport,
        redirect: &ReadRedirect,
    ) -> Result<StreamedReadRedirect> {
        follow_read_redirect_streaming_with_transport(
            transport,
            url::Url::parse("s3://bucket/object").unwrap(),
            redirect,
            None,
            None,
            &retry::RetryConfig::NONE,
            None,
        )
        .await
    }

    fn transport_with_four_byte_parts() -> RedirectTransport {
        RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                part_bytes: 4,
                ..Default::default()
            },
        )
        .unwrap()
    }

    #[tokio::test]
    async fn split_follow_verifies_the_reassembled_bytes() {
        use futures::StreamExt;
        use ovstorage_plugin_test::{RangeFault, RangeOrigin, RangeOriginConfig};
        use sha2::{Digest, Sha256};

        let object = b"abcdefgh";
        let header = "x-amz-checksum-sha256";
        let hex_digest = format!("{:x}", Sha256::digest(object));
        let transport = transport_with_four_byte_parts();
        for corrupt in [false, true] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                object: Arc::new(object.to_vec()),
                extra_headers: vec![(header.into(), hex_digest.clone())],
                faults: if corrupt {
                    vec![RangeFault::CorruptPart(1)]
                } else {
                    vec![]
                },
                ..Default::default()
            })
            .await;
            let mut redirect = redirect_to(origin.url("object"));
            redirect.response_parsing = ResponseParsing {
                declared_etag: Some("version".into()),
                etag_strength: EtagStrength::Strong,
                content_checksum_header: Some(header.into()),
                content_checksum_algorithm: Some(ChecksumAlgorithm::sha256()),
                checksum_headers: [(ChecksumAlgorithm::sha256(), header.into())].into(),
                ..Default::default()
            };
            let mut read = follow_once(&transport, &redirect).await.unwrap();
            assert_eq!(read.content_length, Some(8));
            assert_eq!(read.info.etag.as_deref(), Some("version"));
            let initial = origin.requests();
            assert_eq!(initial.len(), 1);
            assert_eq!(initial[0].range, None);

            let mut bytes = Vec::new();
            while bytes.len() < object.len() {
                bytes.extend_from_slice(&read.stream.next().await.unwrap().unwrap());
            }
            if corrupt {
                assert_ne!(&bytes, object);
                let error = read.stream.next().await.unwrap().unwrap_err();
                assert_eq!(error.code(), ErrorCode::ContentChecksumMismatch);
            } else {
                assert_eq!(&bytes, object);
                assert_eq!(
                    read.info.checksums.get(&ChecksumAlgorithm::sha256()),
                    Some(hex_digest.as_bytes())
                );
            }
            assert!(read.stream.next().await.is_none());
            let requests = origin.requests();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[1].range, Some((4, Some(7))));
            assert_eq!(requests[1].header("if-match"), None);
        }
    }

    #[tokio::test]
    async fn declined_probe_preserves_the_original_206_stream() {
        use futures::StreamExt;
        use ovstorage_plugin_test::{RangeFault, RangeOrigin, RangeOriginConfig};

        let object = b"0123456789abcdef";
        let transport = transport_with_four_byte_parts();
        let range = ByteRange {
            start: 3,
            end_inclusive: Some(20),
        };
        for fault in [
            RangeFault::ChangeTotalOnPart(2),
            RangeFault::ServeFullBodyOnPart(2),
        ] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                object: Arc::new(object.to_vec()),
                etag: Some("v1".into()),
                faults: vec![fault, RangeFault::CorruptPart(2)],
                ..Default::default()
            })
            .await;
            let mut read = follow_read_redirect_streaming_with_transport(
                &transport,
                Url::parse("mock://object").unwrap(),
                &redirect_to(origin.url("object")),
                None,
                Some(&range),
                &retry::RetryConfig::NONE,
                None,
            )
            .await
            .unwrap();
            assert_eq!(read.content_length, Some(13));
            assert_eq!(read.info.size, Some(16));
            let mut bytes = Vec::new();
            while let Some(chunk) = read.stream.next().await {
                bytes.extend_from_slice(&chunk.unwrap());
            }
            assert_eq!(bytes, &object[3..]);
            let requests = origin.requests();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].range, Some((3, Some(20))));
            assert_eq!(requests[1].range, Some((7, Some(10))));
            assert_eq!(requests[1].header("if-match"), Some("\"v1\""));
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_proxy_connection_feeds_the_latch_and_a_latched_follow_never_connects() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let reserved = ScriptedForwardProxy::reserve_down();
        let down = reserved.endpoint().to_owned();
        let cache = ContentCache::parse(&down, true).expect("cache config");
        let policy = fast_latch_policy(1);
        let transport = RedirectTransport::with_dead_proxy_policy(
            Some(cache),
            policy,
            ParallelReadConfig::default(),
        )
        .expect("cache-routed transport");
        let redirect = redirect_to("https://origin.example/object".to_string());

        let first = follow_once(&transport, &redirect)
            .await
            .err()
            .expect("connection refused");
        assert_eq!(first.code(), ErrorCode::Transient);
        assert!(
            !first.message().contains("failing fast"),
            "the first refusal is a real connect attempt: {}",
            first.message()
        );

        // The latch is now open: a new follow is refused before any connection
        // is attempted. Prove it by listening on the very port that refused —
        // a connect attempt would now be accepted and counted.
        let port = url::Url::parse(&down)
            .unwrap()
            .port()
            .expect("down proxy port");
        let listener = reserved.listen();
        let accepts = std::sync::Arc::new(AtomicUsize::new(0));
        let accepts_for_task = accepts.clone();
        tokio::spawn(async move {
            while let Ok((socket, _)) = listener.accept().await {
                accepts_for_task.fetch_add(1, Ordering::SeqCst);
                drop(socket);
            }
        });

        let refused = follow_once(&transport, &redirect)
            .await
            .err()
            .expect("a latched follow fails fast");
        assert_eq!(refused.code(), ErrorCode::Transient);
        assert!(
            refused.message().contains("failing fast")
                && refused.message().contains(&format!("127.0.0.1:{port}")),
            "the fail-fast error must name the proxy: {}",
            refused.message()
        );
        assert_eq!(
            accepts.load(Ordering::SeqCst),
            0,
            "a latched follow must not connect"
        );
    }

    /// The production policy end to end: a proxy that refuses connections
    /// trips the latch on the fourth failed follow, and the next one fails
    /// fast.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_refused_proxy_trips_the_latch_on_the_fourth_failure() {
        let down = ScriptedForwardProxy::spawn_down();
        let cache = ContentCache::parse(&down, true).expect("cache config");
        let transport = RedirectTransport::new(Some(cache)).expect("cache-routed transport");
        let route = transport.via_cache.as_ref().expect("cache route");
        let redirect = redirect_to("https://origin.example/object".to_string());

        for failures in 1..=DEAD_PROXY_FAILURE_THRESHOLD {
            assert_eq!(
                admission(&route.latch, &route.cache.proxy),
                Admission::Closed,
                "{} failures are below the threshold",
                failures - 1
            );
            let error = follow_once(&transport, &redirect)
                .await
                .err()
                .expect("connection refused");
            assert!(
                !error.message().contains("failing fast"),
                "failure {failures} is a real connect attempt: {}",
                error.message()
            );
        }
        let refused = follow_once(&transport, &redirect)
            .await
            .err()
            .expect("the fourth refusal trips the latch");
        assert!(
            refused.message().contains("failing fast")
                && refused.message().contains("(4 consecutive"),
            "{}",
            refused.message()
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_dead_proxy_latch_resets_once_the_proxy_answers_again() {
        use futures::StreamExt;

        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(CannedHttpResponse::new(
            "200 OK", "cached",
        )));
        let cache = ContentCache::parse(proxy.endpoint(), true).expect("cache config");
        let policy = fast_latch_policy(2);
        let transport = RedirectTransport::with_dead_proxy_policy(
            Some(cache),
            policy,
            ParallelReadConfig::default(),
        )
        .expect("cache-routed transport");
        let route = transport.via_cache.as_ref().expect("cache route");
        let redirect = redirect_to("https://origin.example/object".to_string());

        route.latch.record_failure(&route.cache.proxy);
        route.latch.record_failure(&route.cache.proxy);
        let refused = follow_once(&transport, &redirect)
            .await
            .err()
            .expect("tripped latch");
        assert_eq!(refused.code(), ErrorCode::Transient);
        assert_eq!(proxy.hits(), 0, "a latched follow never reaches the proxy");

        // After the cool-down the probe goes through and its response closes
        // the latch; the failure count starts over from zero.
        tokio::time::sleep(std::time::Duration::from_millis(120)).await;
        let StreamedReadRedirect { mut stream, .. } = follow_once(&transport, &redirect)
            .await
            .expect("the probe after the cool-down succeeds");
        let mut body = Vec::new();
        while let Some(frame) = stream.next().await {
            body.extend_from_slice(&frame.expect("probe body"));
        }
        assert_eq!(body, b"cached");
        assert_eq!(proxy.hits(), 1);
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Closed
        );
        route.latch.record_failure(&route.cache.proxy);
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Closed,
            "one failure after a success is below the threshold again"
        );
    }

    /// A stand-in proxy that counts the connections it accepts and holds every
    /// request unanswered until [`Self::open`], then answers `200 cached`, so
    /// a test can keep a follow in flight for as long as it needs.
    struct GatedProxy {
        endpoint: String,
        accepts: Arc<std::sync::atomic::AtomicUsize>,
        gate: Arc<tokio::sync::Semaphore>,
    }

    impl GatedProxy {
        async fn spawn() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let endpoint = format!("http://{}", listener.local_addr().expect("local_addr"));
            let accepts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            // No permits are ever added: closing the semaphore is what lets
            // every held request, and every later one, through.
            let gate = Arc::new(tokio::sync::Semaphore::new(0));
            let (counted, held) = (accepts.clone(), gate.clone());
            tokio::spawn(async move {
                while let Ok((mut socket, _)) = listener.accept().await {
                    counted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    let held = held.clone();
                    tokio::spawn(async move {
                        let mut head = Vec::new();
                        let mut byte = [0u8; 1];
                        while !head.ends_with(b"\r\n\r\n") {
                            match socket.read(&mut byte).await {
                                Ok(1) => head.push(byte[0]),
                                _ => return,
                            }
                        }
                        let _closed = held.acquire().await;
                        let _ = socket
                            .write_all(
                                b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\
                                  X-Cache-Status: MISS\r\nConnection: close\r\n\r\ncached",
                            )
                            .await;
                    });
                }
            });
            Self {
                endpoint,
                accepts,
                gate,
            }
        }

        fn accepts(&self) -> usize {
            self.accepts.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn open(&self) {
            self.gate.close();
        }
    }

    /// Wait for `condition`, failing the test after five seconds.
    async fn eventually(what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + std::time::Duration::from_secs(5);
        while !condition() {
            assert!(Instant::now() < deadline, "timed out waiting for {what}");
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    }

    /// A cache-routed transport over `proxy` whose latch has tripped and whose
    /// cool-down is already over: the next new follow is the half-open probe.
    /// The cool-down is long, so a latch the probe re-opens stays open for the
    /// rest of the test however slowly it runs.
    fn half_open_transport(proxy: &str) -> RedirectTransport {
        let cache = ContentCache::parse(proxy, true).expect("cache config");
        let policy = DeadProxyPolicy {
            threshold: 1,
            window: std::time::Duration::from_secs(60),
            cooldown: std::time::Duration::from_secs(60),
        };
        let transport = RedirectTransport::with_dead_proxy_policy(
            Some(cache),
            policy,
            ParallelReadConfig::default(),
        )
        .expect("cache-routed transport");
        let route = transport.via_cache.as_ref().expect("cache route");
        route.latch.record_failure(&route.cache.proxy);
        // End the cool-down without waiting it out.
        route.latch.lock().open_until = Some(Instant::now());
        transport
    }

    fn spawn_follow(
        transport: &RedirectTransport,
        redirect: &ReadRedirect,
    ) -> tokio::task::JoinHandle<Result<()>> {
        let (transport, redirect) = (transport.clone(), redirect.clone());
        tokio::spawn(async move { follow_once(&transport, &redirect).await.map(drop) })
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn after_the_cool_down_one_concurrent_follow_probes_and_the_rest_fail_fast() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let proxy = GatedProxy::spawn().await;
        let transport = half_open_transport(&proxy.endpoint);
        let redirect = redirect_to("https://origin.example/object".to_string());

        const FOLLOWS: usize = 6;
        let finished = Arc::new(AtomicUsize::new(0));
        let follows: Vec<_> = (0..FOLLOWS)
            .map(|_| {
                let follow = spawn_follow(&transport, &redirect);
                let finished = finished.clone();
                tokio::spawn(async move {
                    let result = follow.await.expect("follow task");
                    finished.fetch_add(1, Ordering::SeqCst);
                    result
                })
            })
            .collect();
        eventually("every follow but the probe to fail fast", || {
            finished.load(Ordering::SeqCst) == FOLLOWS - 1 && proxy.accepts() == 1
        })
        .await;

        // A header-authorized follow goes direct and the latch never gates it,
        // not even while the probe is out.
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", "direct"));
        let mut direct = redirect_to(format!("{}/object", origin.endpoint()));
        direct
            .request
            .headers
            .push(("Authorization".into(), "Bearer account-token".into()));
        follow_once(&transport, &direct)
            .await
            .expect("a direct follow is never gated");
        assert_eq!(origin.hits(), 1);

        proxy.open();
        let mut probes = 0;
        for follow in follows {
            match follow.await.expect("follow task") {
                Ok(()) => probes += 1,
                Err(error) => {
                    assert_eq!(error.code(), ErrorCode::Transient);
                    assert!(
                        error.message().contains("failing fast"),
                        "{}",
                        error.message()
                    );
                }
            }
        }
        assert_eq!(probes, 1, "exactly one follow probed the proxy");
        assert_eq!(proxy.accepts(), 1, "and only it reached the proxy");

        // The probe's response closed the latch for everyone.
        let route = transport.via_cache.as_ref().expect("cache route");
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Closed
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_failed_probe_follow_reopens_the_cool_down() {
        let refusing = ScriptedForwardProxy::spawn_refusing();
        let transport = half_open_transport(refusing.endpoint());
        let redirect = redirect_to("https://origin.example/object".to_string());

        let probe = follow_once(&transport, &redirect)
            .await
            .err()
            .expect("the proxy drops the probe's connection");
        assert!(
            !probe.message().contains("failing fast"),
            "the probe is a real attempt: {}",
            probe.message()
        );
        assert_eq!(refusing.accepts(), 1);

        let refused = follow_once(&transport, &redirect)
            .await
            .err()
            .expect("the failed probe re-opened the latch");
        assert!(
            refused.message().contains("failing fast for another"),
            "a fresh cool-down, not a half-open wait: {}",
            refused.message()
        );
        assert_eq!(refusing.accepts(), 1, "the re-opened latch never connects");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_cancelled_probe_hands_the_slot_back() {
        let proxy = GatedProxy::spawn().await;
        let transport = half_open_transport(&proxy.endpoint);
        let redirect = redirect_to("https://origin.example/object".to_string());

        let probe = spawn_follow(&transport, &redirect);
        eventually("the probe to reach the proxy", || proxy.accepts() == 1).await;
        follow_once(&transport, &redirect)
            .await
            .err()
            .expect("the probe holds the slot");

        // Cancelled before the proxy answered: no verdict, so the slot goes
        // back and the next follow probes in its place.
        probe.abort();
        assert!(probe.await.expect_err("aborted").is_cancelled());
        let next = spawn_follow(&transport, &redirect);
        eventually("the next follow to probe", || proxy.accepts() == 2).await;
        proxy.open();
        next.await
            .expect("follow task")
            .expect("the new probe gets its answer");
        let route = transport.via_cache.as_ref().expect("cache route");
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Closed
        );
    }

    /// The latch's evidence rule, held against the errors reqwest really
    /// produces. A proxy that refuses the connection, fails the TLS
    /// handshake, or drops the connection before answering failed on the
    /// proxy hop. A request the proxy accepted and has not answered by the
    /// header deadline did not: a slow origin behind a healthy proxy fails
    /// exactly that way.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn only_failures_traced_to_the_proxy_hop_are_proxy_hop_failures() {
        async fn fail_through(proxy: &str) -> reqwest::Error {
            reqwest::Client::builder()
                .proxy(reqwest::Proxy::all(proxy).expect("proxy"))
                .read_timeout(std::time::Duration::from_millis(200))
                .build()
                .expect("client")
                .get("http://origin.example/object")
                .send()
                .await
                .expect_err("no response")
        }

        let refused = fail_through(&ScriptedForwardProxy::spawn_down()).await;
        assert!(refused.is_connect(), "{refused:?}");
        assert!(is_proxy_hop_failure(&refused));

        let refusing = ScriptedForwardProxy::spawn_refusing();
        let handshake = fail_through(&refusing.https_endpoint()).await;
        assert!(handshake.is_connect(), "{handshake:?}");
        assert!(is_proxy_hop_failure(&handshake));

        let dropped = fail_through(refusing.endpoint()).await;
        assert!(
            !dropped.is_connect() && !dropped.is_timeout(),
            "{dropped:?}"
        );
        assert!(is_proxy_hop_failure(&dropped));

        let stalled = GatedProxy::spawn().await;
        let header_deadline = fail_through(&stalled.endpoint).await;
        assert!(
            header_deadline.is_timeout() && !header_deadline.is_connect(),
            "{header_deadline:?}"
        );
        assert!(!is_proxy_hop_failure(&header_deadline));
    }

    /// Requests the proxy holds past the header deadline are no evidence
    /// against it, however many pile up: the latch stays closed, and the next
    /// read still reaches the proxy.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_slow_origin_behind_a_healthy_proxy_never_trips_the_latch() {
        let proxy = GatedProxy::spawn().await;
        let cache = ContentCache::parse(&proxy.endpoint, true).expect("cache config");
        let transport = RedirectTransport::new(Some(cache)).expect("cache-routed transport");
        let route = transport.via_cache.as_ref().expect("cache route");

        for _ in 0..2 * DEAD_PROXY_FAILURE_THRESHOLD {
            // A short per-request timeout stands in for the 30 s header
            // deadline: reqwest fails both the same way, with a request error
            // caused by its `TimedOut`.
            let request = transport
                .request(reqwest::Method::GET, "https://origin.example/object")
                .timeout(std::time::Duration::from_millis(50))
                .build()
                .expect("request");
            let error = transport
                .send(request, RequestClass::Data, false)
                .await
                .expect_err("the proxy never answers in time");
            assert_eq!(error.code(), ErrorCode::Transient);
        }
        assert!(proxy.accepts() >= 1, "the requests reached the proxy");
        assert_eq!(route.latch.lock().consecutive_failures, 0);
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Closed
        );

        proxy.open();
        follow_once(
            &transport,
            &redirect_to("https://origin.example/object".to_string()),
        )
        .await
        .expect("the next read reaches the proxy");
    }

    /// A follow that starts direct and is re-minted onto the cache route is
    /// admitted there as a new follow would be: on a half-open latch it takes
    /// the probe slot, so no other follow probes alongside it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirect_re_minted_onto_the_cache_route_takes_the_probe_slot() {
        let proxy = GatedProxy::spawn().await;
        let transport = half_open_transport(&proxy.endpoint);
        let route = transport.via_cache.as_ref().expect("cache route");
        // The first redirect carries its grant in a header, so it goes
        // direct, and the origin rejects it as it would a stale grant...
        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new("403 Forbidden", ""));
        let mut direct = redirect_to(format!("{}/object", origin.endpoint()));
        direct
            .request
            .headers
            .push(("Authorization".into(), "Bearer account-token".into()));
        // ...and its replacement carries the grant in the URL, so it takes
        // the cache route.
        let presigned = redirect_to("https://origin.example/object?sig=fresh".to_string());
        let mint: RedirectMint = Arc::new(move || {
            let presigned = presigned.clone();
            Box::pin(async move { Ok(presigned) })
        });
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let follow = {
            let transport = transport.clone();
            tokio::spawn(async move {
                follow_read_redirect_streaming_with_transport(
                    &transport,
                    url::Url::parse("s3://bucket/object").unwrap(),
                    &direct,
                    None,
                    None,
                    &retry_cfg,
                    Some(mint),
                )
                .await
                .map(drop)
            })
        };

        eventually("the re-minted follow to reach the proxy", || {
            proxy.accepts() == 1
        })
        .await;
        assert_eq!(origin.hits(), 1, "the first attempt went direct");
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Refused,
            "the re-minted follow holds the probe slot"
        );

        proxy.open();
        follow
            .await
            .expect("follow task")
            .expect("the probe gets its answer");
        assert_eq!(
            admission(&route.latch, &route.cache.proxy),
            Admission::Closed
        );
    }

    /// Behavior of the test HTTP server's response to a Range request.
    #[derive(Clone)]
    enum RangeBehavior {
        /// Honor the request — 206 with the supplied body when Range
        /// was sent, 200 with the supplied body otherwise.
        Honor { body: Vec<u8> },
        /// Ignore the Range header — always 200 with the full body.
        /// Exercises the client-side slicing path.
        Ignore { body: Vec<u8> },
    }

    impl RangeBehavior {
        fn honor() -> Self {
            // Range-injection tests request bytes=100-199. Keep the synthetic
            // 206 internally consistent now that the follower validates both
            // the declared span and Content-Length.
            Self::Honor { body: vec![0; 100] }
        }
    }

    /// Spin up a one-shot HTTP server on 127.0.0.1:0. Accepts a single
    /// connection, parses request headers, responds based on
    /// `behavior`, and sends the captured headers through the
    /// returned `oneshot`.
    async fn spawn_capture_server(
        behavior: RangeBehavior,
    ) -> (u16, tokio::sync::oneshot::Receiver<Vec<(String, String)>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        let (tx, rx) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut buf = vec![0u8; 8 * 1024];
            let mut total = 0usize;
            while total < buf.len() {
                let n = socket.read(&mut buf[total..]).await.unwrap_or(0);
                if n == 0 {
                    break;
                }
                total += n;
                if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let headers_blob = String::from_utf8_lossy(&buf[..total]).to_string();
            let mut headers: Vec<(String, String)> = Vec::new();
            for line in headers_blob.lines().skip(1) {
                if line.is_empty() {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    headers.push((name.trim().to_string(), value.trim().to_string()));
                }
            }
            let requested_range = headers
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("range"))
                .map(|(_, value)| value.clone());
            let had_range = requested_range.is_some();
            let _ = tx.send(headers);
            let (status_line, body) = match (&behavior, had_range) {
                (RangeBehavior::Honor { body }, true) => {
                    let range = requested_range
                        .as_deref()
                        .and_then(|value| value.strip_prefix("bytes="))
                        .expect("test request carries a bytes range");
                    (
                        format!(
                            "HTTP/1.1 206 Partial Content\r\n\
                             Content-Range: bytes {range}/*\r\n",
                        ),
                        body.clone(),
                    )
                }
                (RangeBehavior::Honor { body }, false) | (RangeBehavior::Ignore { body }, _) => {
                    ("HTTP/1.1 200 OK\r\n".to_string(), body.clone())
                }
            };
            let head = format!("{status_line}Content-Length: {}\r\n\r\n", body.len());
            let _ = socket.write_all(head.as_bytes()).await;
            let _ = socket.write_all(&body).await;
            let _ = socket.shutdown().await;
        });
        (port, rx)
    }

    /// The write-path twin of [`redirect_to`], identical in every field the
    /// delegability predicate reads, so a read/write comparison measures the
    /// predicate rather than a difference between two fixtures.
    fn write_redirect_to(url: String) -> WriteRedirect {
        let physical_url_prefix = url.clone();
        WriteRedirect {
            request: HttpRequest {
                method: "PUT".into(),
                url,
                headers: Vec::new(),
            },
            body_source: RedirectBodySource::Empty,
            result_capture: ResultCapture::default(),
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            scope: RedirectScope {
                physical_url_prefix,
                operations: AccessOps {
                    write: true,
                    ..Default::default()
                },
                expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
                credential: RedirectCredential::None,
            },
            audit_id: String::new(),
            policy_epoch: 0,
        }
    }

    fn has_range_header(headers: &[(String, String)]) -> Option<&str> {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("range"))
            .map(|(_, v)| v.as_str())
    }

    #[test]
    fn redirect_scope_requires_the_requested_operation() {
        let mut redirect = redirect_to("https://storage.example/bucket/object".into());
        redirect.scope.operations.read = false;

        let error = ensure_read_redirect_valid(&redirect).expect_err("read must be denied");

        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    /// A backend-minted redirect aimed at a cloud instance-metadata endpoint
    /// is refused before any request is sent. Nothing listens at these
    /// addresses in the test, so a follower that dialed them would surface a
    /// transport error (or hang on a link-local route) rather than this typed
    /// refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_redirect_follower_refuses_a_backend_minted_instance_metadata_redirect() {
        for target in [
            "http://169.254.169.254/latest/meta-data/iam/security-credentials/",
            "https://metadata.google.internal/computeMetadata/v1/instance/service-accounts/",
            "http://[fd00:ec2::254]/latest/api/token",
        ] {
            let redirect = redirect_to(target.into());
            let error = follow_read_redirect_streaming(
                url::Url::parse("omni://server/object").unwrap(),
                &redirect,
                None,
                None,
                &retry::RetryConfig::default(),
                None,
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{target} must be refused"));
            assert_eq!(error.code(), ErrorCode::PermissionDenied, "case: {target}");
            let text = error.to_string();
            assert!(
                text.contains("instance-metadata")
                    && !text.contains("security-credentials")
                    && !text.contains("service-accounts")
                    && !text.contains("api/token"),
                "the refusal names the origin only: {text}"
            );
        }
    }

    /// A redirect re-minted on expiry may point anywhere the backend chooses,
    /// so the fresh redirect is judged on its own rather than trusted because
    /// the stale one passed.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_re_minted_redirect_to_an_instance_metadata_host_is_refused() {
        let mut stale = redirect_to("http://127.0.0.1:1/stale".into());
        stale.expires_at = std::time::UNIX_EPOCH;
        stale.scope.expires_at = std::time::UNIX_EPOCH;
        let fresh = redirect_to("http://169.254.169.254/latest/meta-data/".into());
        let mint: RedirectMint = std::sync::Arc::new(move || {
            let fresh = fresh.clone();
            Box::pin(async move { Ok(fresh) })
        });

        let error = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &stale,
            None,
            None,
            &retry::RetryConfig::default(),
            Some(mint),
        )
        .await
        .err()
        .expect("a re-minted redirect to an instance-metadata host must be refused");

        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    /// The write executors validate through the same scope check as the read
    /// follower, so both paths refuse an instance-metadata destination before
    /// dispatch and neither depends on the other's guard.
    #[test]
    fn a_write_redirect_to_an_instance_metadata_host_is_refused_before_dispatch() {
        let write = write_redirect_to("http://169.254.169.254/latest/api/token".into());
        let error = ensure_write_redirect_valid(&write)
            .expect_err("a write redirect to an instance-metadata host must be refused");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);

        let read = redirect_to("https://metadata.google.internal/computeMetadata/v1/".into());
        let error = ensure_read_redirect_valid(&read)
            .expect_err("a read redirect to an instance-metadata host must be refused");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    #[test]
    fn redirect_methods_are_constrained_by_operation() {
        let mut read = redirect_to("https://storage.example/object".into());
        read.request.method = "DELETE".into();
        let error = ensure_read_redirect_valid(&read)
            .expect_err("a read capability must not authorize DELETE");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);

        read.request.method = "not a method".into();
        let error = ensure_read_redirect_valid(&read)
            .expect_err("a malformed method must not silently become GET");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);

        let expires_at = SystemTime::now() + std::time::Duration::from_secs(60);
        let mut write = WriteRedirect {
            request: HttpRequest {
                method: "GET".into(),
                url: "https://storage.example/object".into(),
                headers: Vec::new(),
            },
            body_source: RedirectBodySource::Empty,
            result_capture: ResultCapture::default(),
            expires_at,
            scope: RedirectScope {
                physical_url_prefix: "https://storage.example/object".into(),
                operations: AccessOps {
                    write: true,
                    ..Default::default()
                },
                expires_at,
                credential: RedirectCredential::None,
            },
            audit_id: String::new(),
            policy_epoch: 0,
        };
        let error = ensure_write_redirect_valid(&write)
            .expect_err("a write capability must not authorize GET");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);

        write.request.method = "DELETE".into();
        let error = ensure_write_redirect_valid(&write)
            .expect_err("a write capability must not authorize DELETE");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);

        for method in ["PUT", "POST", "PATCH"] {
            write.request.method = method.into();
            ensure_write_redirect_valid(&write)
                .unwrap_or_else(|error| panic!("{method} should be permitted: {error}"));
        }
    }

    #[test]
    fn ambient_credential_headers_make_a_read_redirect_non_delegable() {
        for name in ["Authorization", "Proxy-Authorization", "Cookie"] {
            let mut redirect = redirect_to("https://storage.example/object".into());
            redirect
                .request
                .headers
                .push((name.into(), "secret".into()));
            assert!(!read_redirect_is_safely_delegable(&redirect), "{name}");
        }
        let mut presigned =
            redirect_to("https://storage.example/object?X-Amz-Signature=resource-scoped".into());
        presigned.scope.physical_url_prefix = "https://storage.example/object".into();
        assert!(read_redirect_is_safely_delegable(&presigned));
    }

    #[test]
    fn a_read_redirect_with_a_credential_header_is_header_authorized() {
        for name in [
            "Authorization",
            "Cookie",
            "Authorization-Token",
            "X-Api-Key",
        ] {
            let mut redirect = redirect_to("https://storage.example/object".into());
            redirect
                .request
                .headers
                .push((name.into(), "secret".into()));
            assert!(read_redirect_authorizes_in_headers(&redirect), "{name}");
        }

        // URL userinfo becomes `Authorization: Basic` when reqwest builds the
        // request, so it is a header credential although no header names it.
        for url in [
            "http://alice:secret@origin.example/object",
            "https://alice@origin.example/object",
        ] {
            assert!(
                read_redirect_authorizes_in_headers(&redirect_to(url.into())),
                "{url}"
            );
        }

        // An account-wide SAS is declared connection-scoped, but its grant is
        // in the URL; the headers beside it are inert.
        let mut sas = redirect_to("https://acct.blob.example/c/blob?sv=2024&sig=s".into());
        sas.scope.credential = RedirectCredential::Connection;
        for (name, value) in [
            ("x-ms-version", "2024-11-04"),
            ("Range", "bytes=0-9"),
            ("If-Match", "\"v1\""),
            ("x-goog-if-generation-match", "7"),
            ("user-agent", "ovstorage"),
        ] {
            sas.request.headers.push((name.into(), value.into()));
        }
        assert!(!read_redirect_authorizes_in_headers(&sas));
    }

    /// The shared predicate's answer for each of the four declarations, and
    /// that this crate's read wrapper does not diverge from it.
    ///
    /// **This is not the symmetry test**, and an earlier version of this
    /// comment claimed it was. `read_redirect_is_safely_delegable` is defined
    /// as a call to `redirect_is_delegable` with the same two arguments, so
    /// comparing the two here is comparing a function to itself; what the
    /// comparison is worth is that the wrapper keeps forwarding rather than
    /// growing a rule of its own. The table is the substance: it fails if any
    /// declaration's answer changes.
    ///
    /// The real read/write symmetry constraint is between the two host guards,
    /// which are separately written functions with different return types.
    /// This crate cannot see them — it has no dependency on any broker crate —
    /// so that assertion lives in the broker, as
    /// `the_read_and_write_guards_agree_on_every_declaration`.
    #[test]
    fn the_shared_predicate_answers_each_declaration_the_same_way_both_wrappers_do() {
        let cases = [
            (RedirectCredential::Unspecified, false),
            (RedirectCredential::None, true),
            (RedirectCredential::Request, true),
            (RedirectCredential::Connection, false),
        ];
        // A header set that the inert allowlist accepts, so this test measures
        // the declaration rather than the backstop.
        let inert = vec![("Content-Type".to_string(), "text/plain".to_string())];

        for (declared, expected) in cases {
            let mut read = redirect_to("https://storage.example/object".into());
            read.scope.credential = declared;
            read.request.headers = inert.clone();

            let mut write = write_redirect_to("https://storage.example/object".into());
            write.scope.credential = declared;
            write.request.headers = inert.clone();

            let read_allows = read_redirect_is_safely_delegable(&read);
            // The bare predicate, spelled as a host's out-edge spells it. This
            // is the same function the wrapper above forwards to, so the
            // equality below is weak; the per-row expectation is what carries
            // this test.
            let write_allows =
                redirect_is_delegable(write.scope.credential, &write.request.headers);

            assert_eq!(
                read_allows, expected,
                "read path disagreed for {declared:?}"
            );
            assert_eq!(
                read_allows, write_allows,
                "read and write paths disagreed for {declared:?}: \
                 read={read_allows}, write={write_allows}"
            );
        }
    }

    /// The declaration decides, and inspection may only lower it. A backend
    /// that declares a request-scoped credential and then attaches a header
    /// this host cannot account for is treated as connection-scoped — which is
    /// what makes a declaration mistake cost a proxied transfer instead of a
    /// disclosure.
    #[test]
    fn an_unrecognised_header_demotes_a_request_scoped_declaration() {
        // Not `Authorization`: the point is that the backstop no longer depends
        // on knowing a credential's name. This is the header set Nucleus LFT
        // actually attaches, which the old three-name check let through.
        for name in ["Authorization-Token", "Connection-Signature"] {
            let mut redirect = redirect_to("https://storage.example/object".into());
            redirect.scope.credential = RedirectCredential::Request;
            redirect
                .request
                .headers
                .push((name.into(), "secret".into()));
            assert!(
                !read_redirect_is_safely_delegable(&redirect),
                "{name} must demote a Request declaration"
            );
        }

        // And the demotion is one-way: an inert header set cannot raise a
        // connection-wide declaration into a delegable one.
        let mut declared_broad = redirect_to("https://storage.example/object".into());
        declared_broad.scope.credential = RedirectCredential::Connection;
        assert!(!read_redirect_is_safely_delegable(&declared_broad));
    }

    #[test]
    fn redirect_scope_rejects_a_canonicalized_path_escape() {
        let mut redirect = redirect_to("https://storage.example/allowed/../outside/object".into());
        redirect.scope.physical_url_prefix = "https://storage.example/allowed/".into();

        let error = ensure_read_redirect_valid(&redirect).expect_err("escaped URL must be denied");

        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    #[test]
    fn redirect_scope_ignores_signed_prefix_query_and_fragment() {
        let mut redirect =
            redirect_to("https://storage.example/bucket/object?X-Amz-Signature=request".into());
        redirect.scope.physical_url_prefix =
            "https://storage.example/bucket/object?X-Amz-Signature=scope#ignored".into();

        ensure_read_redirect_valid(&redirect)
            .expect("query and fragment do not narrow an authority/path scope");
    }

    #[cfg(unix)]
    #[test]
    fn file_redirect_scope_rejects_percent_decoded_parent_escape() {
        let root = tempfile::tempdir().expect("tempdir");
        let allowed = root.path().join("nested/allowed");
        let prefix = url::Url::from_directory_path(&allowed).expect("directory URL");
        let escaped = format!("{}..%2F..%2Foutside", prefix.as_str());
        let mut redirect = redirect_to(escaped);
        redirect.scope.physical_url_prefix = prefix.to_string();

        let error = ensure_read_redirect_valid(&redirect)
            .expect_err("decoded parent components must not escape the file scope");

        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn file_redirect_scope_rejects_symlinked_parent_escape() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("tempdir");
        let allowed = root.path().join("allowed");
        let outside = root.path().join("outside");
        std::fs::create_dir_all(&allowed).expect("allowed");
        std::fs::create_dir_all(&outside).expect("outside");
        symlink(&outside, allowed.join("out")).expect("symlink");
        let prefix = url::Url::from_directory_path(&allowed).expect("directory URL");
        let request = url::Url::from_file_path(allowed.join("out/secret")).expect("file URL");
        let mut redirect = redirect_to(request.to_string());
        redirect.scope.physical_url_prefix = prefix.to_string();

        let error = ensure_read_redirect_valid(&redirect)
            .expect_err("a planted symlink must not escape the file scope");

        assert_eq!(error.code(), ErrorCode::PermissionDenied);

        let expires_at = SystemTime::now() + std::time::Duration::from_secs(60);
        let write = WriteRedirect {
            request: HttpRequest {
                method: "PUT".into(),
                url: request.to_string(),
                headers: Vec::new(),
            },
            body_source: RedirectBodySource::Empty,
            result_capture: ResultCapture::default(),
            expires_at,
            scope: RedirectScope {
                physical_url_prefix: prefix.to_string(),
                operations: AccessOps {
                    write: true,
                    ..Default::default()
                },
                expires_at,
                credential: RedirectCredential::None,
            },
            audit_id: String::new(),
            policy_epoch: 0,
        };
        let error = ensure_write_redirect_valid(&write)
            .expect_err("a write must not follow a symlinked parent outside the file scope");
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
    }

    #[test]
    fn redirect_scope_expiry_is_a_hard_deadline() {
        let mut redirect = redirect_to("https://storage.example/bucket/object".into());
        redirect.scope.expires_at = SystemTime::now() - std::time::Duration::from_secs(1);

        let error = ensure_read_redirect_valid(&redirect).expect_err("scope must be expired");

        assert_eq!(error.code(), ErrorCode::RedirectExpired);
    }

    #[tokio::test]
    async fn reqwest_failures_do_not_expose_the_signed_request_url() {
        let down = ScriptedForwardProxy::spawn_refusing();
        let address = down.endpoint().strip_prefix("http://").unwrap();
        let request = HttpRequest {
            method: "GET".into(),
            url: format!(
                "http://{address}/object?X-Amz-Credential=credential&X-Amz-Signature=TOPSECRET"
            ),
            headers: Vec::new(),
        };

        let error = execute_reqwest_redirect(&direct_transport(), &request, &[], 0)
            .await
            .expect_err("a connection closed before any HTTP response must fail");

        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(!error.to_string().contains("TOPSECRET"));
        assert!(!error.to_string().contains("X-Amz-Signature"));
        assert!(!error.to_string().contains(address));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn zero_body_capture_does_not_drain_an_unbounded_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("local address");
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = vec![0u8; 4096];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nbody-prefix")
                .await
                .expect("write response prefix");
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let request = HttpRequest {
            method: "PUT".into(),
            url: format!("http://{address}/upload"),
            headers: Vec::new(),
        };

        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            execute_reqwest_redirect(&direct_transport(), &request, &[], 0),
        )
        .await
        .expect("a zero-byte capture must return after headers")
        .expect("response headers are valid");

        assert!(result.captured_body.is_empty());
    }

    // This case isolates transient retry during the header phase; the
    // mid-stream resume cases live in `resume_hardening_tests` below.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_read_redirect_streaming_retries_transient_http_until_headers() {
        use futures::StreamExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        let hits = Arc::new(AtomicUsize::new(0));
        let server_hits = hits.clone();
        tokio::spawn(async move {
            // First request: one-off 503. Second: 200 with the body.
            for round in 0..2 {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 8 * 1024];
                let mut total = 0usize;
                while total < buf.len() {
                    let n = socket.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                server_hits.fetch_add(1, Ordering::SeqCst);
                let response: &[u8] = if round == 0 {
                    b"HTTP/1.1 503 Service Unavailable\r\nretry-after: 0\r\n\
                      content-length: 0\r\nconnection: close\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\ncontent-length: 7\r\n\
                      connection: close\r\n\r\nretried"
                };
                let _ = socket.write_all(response).await;
                let _ = socket.shutdown().await;
            }
        });

        let redirect = redirect_to(format!("http://127.0.0.1:{port}/object"));
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            None,
            &retry_cfg,
            None,
        )
        .await
        .expect("a one-off 503 must be retried until response headers arrive");
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.expect("body chunk"));
        }
        assert_eq!(bytes, b"retried");
        assert_eq!(hits.load(Ordering::SeqCst), 2, "exactly one retry");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_read_redirect_streaming_adds_range_header() {
        let (port, rx) = spawn_capture_server(RangeBehavior::honor()).await;
        let redirect = redirect_to(format!("http://127.0.0.1:{port}/test"));
        let range = ByteRange {
            start: 100,
            end_inclusive: Some(199),
        };
        let _ = follow_read_redirect_streaming(
            url::Url::parse("omni://server/test").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .expect("streaming follower ok");
        let headers = tokio::time::timeout(std::time::Duration::from_secs(2), rx)
            .await
            .expect("server captured headers within 2s")
            .expect("oneshot fired");
        assert_eq!(
            has_range_header(&headers),
            Some("bytes=100-199"),
            "Range header must be present on streaming path; got headers={headers:?}",
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follower_emits_one_authoritative_range_and_if_match_header() {
        let (port, rx) = spawn_capture_server(RangeBehavior::honor()).await;
        let mut redirect = redirect_to(format!("http://127.0.0.1:{port}/test"));
        redirect.request.headers = vec![
            ("Range".into(), "bytes=0-9".into()),
            ("If-Match".into(), "\"stale\"".into()),
        ];
        let range = ByteRange {
            start: 100,
            end_inclusive: Some(199),
        };

        let _response = send_streaming_request(
            &direct_transport(),
            &redirect,
            Some(&range),
            Some(&(
                reqwest::header::IF_MATCH,
                reqwest::header::HeaderValue::from_static("\"current\""),
            )),
            None,
        )
        .await
        .expect("request succeeds");
        let headers = rx.await.expect("server captured headers");
        let range_values: Vec<_> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("range"))
            .map(|(_, value)| value.as_str())
            .collect();
        let if_match_values: Vec<_> = headers
            .iter()
            .filter(|(name, _)| name.eq_ignore_ascii_case("if-match"))
            .map(|(_, value)| value.as_str())
            .collect();

        assert_eq!(range_values, vec!["bytes=100-199"]);
        assert_eq!(if_match_values, vec!["\"current\""]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follower_derives_host_from_the_validated_url() {
        let (port, rx) = spawn_capture_server(RangeBehavior::honor()).await;
        let mut redirect = redirect_to(format!("http://127.0.0.1:{port}/test"));
        redirect
            .request
            .headers
            .push(("Host".into(), "admin.internal".into()));

        let _response = send_streaming_request(&direct_transport(), &redirect, None, None, None)
            .await
            .expect("request succeeds");
        let headers = rx.await.expect("server captured headers");
        let host = headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("host"))
            .map(|(_, value)| value.as_str());

        let expected_host = format!("127.0.0.1:{port}");
        assert_eq!(host, Some(expected_host.as_str()));
        assert_ne!(host, Some("admin.internal"));
    }

    /// Streaming counterpart: 200-with-full-body must be sliced
    /// client-side, not rejected. The wrapper stops pulling from the
    /// upstream once the slice is filled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_read_redirect_streaming_slices_200_response() {
        use futures::StreamExt;
        let (port, _rx) = spawn_capture_server(RangeBehavior::Ignore {
            body: b"0123456789".to_vec(),
        })
        .await;
        let redirect = redirect_to(format!("http://127.0.0.1:{port}/test"));
        let range = ByteRange {
            start: 2,
            end_inclusive: Some(5),
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/test").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .expect("streaming slice must succeed on 200-with-full-body");
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk.expect("chunk ok"));
        }
        assert_eq!(&bytes[..], b"2345");
    }

    /// Inverted range on the streaming path: must fail validation at
    /// the entry, NOT reach `range_filter_stream` (whose slice would
    /// panic the worker thread on `slice(5..3)`).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_read_redirect_streaming_rejects_inverted_range() {
        let (port, _rx) = spawn_capture_server(RangeBehavior::Ignore {
            body: b"0123456789".to_vec(),
        })
        .await;
        let redirect = redirect_to(format!("http://127.0.0.1:{port}/test"));
        let range = ByteRange {
            start: 5,
            end_inclusive: Some(2),
        };
        let err = follow_read_redirect_streaming(
            url::Url::parse("omni://server/test").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .err()
        .expect("inverted range must error");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// A range that starts past EOF on a 200-OK 10-byte body: the
    /// buffered path errors loudly with InvalidArgument; the
    /// streaming path must too. Without the EOF guard, the wrapper
    /// would yield an empty stream and the caller would think the
    /// slice was satisfied.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follow_read_redirect_streaming_rejects_start_past_eof() {
        use futures::StreamExt;
        let (port, _rx) = spawn_capture_server(RangeBehavior::Ignore {
            body: b"0123456789".to_vec(),
        })
        .await;
        let redirect = redirect_to(format!("http://127.0.0.1:{port}/test"));
        let range = ByteRange {
            start: 100,
            end_inclusive: Some(200),
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/test").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .expect("entry call should succeed (validation is structural, EOF check streams)");
        // Drain the stream; the wrapper surfaces InvalidArgument at
        // end-of-upstream when no bytes were ever in range.
        let mut last_err = None;
        while let Some(frame) = stream.next().await {
            if let Err(err) = frame {
                last_err = Some(err);
                break;
            }
        }
        let err = last_err.expect("start-past-EOF must surface as Err frame, not silent empty");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }
}

/// Regression coverage for the mid-stream-resume and file-staging hardening.
#[cfg(test)]
mod resume_hardening_tests {
    use super::*;
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    /// Per-connection captured request headers, indexed by connection order.
    type CapturedRequests = Arc<std::sync::Mutex<Vec<Vec<(String, String)>>>>;

    /// One scripted HTTP response, served on its own connection.
    struct ScriptedResponse {
        /// Status line + headers, WITHOUT the trailing blank line or
        /// `Content-Length` (the server appends `Content-Length`).
        head: String,
        /// Bytes actually written to the socket before it is closed.
        body: Vec<u8>,
        /// Declared `Content-Length`. When it exceeds `body.len()` the
        /// transfer is truncated — reqwest surfaces a mid-stream body error,
        /// which drives the resume engine.
        content_length: usize,
    }

    /// Accept one connection per scripted response, recording each request's
    /// headers into the returned shared vector (indexed by connection order).
    async fn spawn_scripted_server(responses: Vec<ScriptedResponse>) -> (u16, CapturedRequests) {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        let captured: CapturedRequests = Arc::new(std::sync::Mutex::new(Vec::new()));
        let captured_task = captured.clone();
        tokio::spawn(async move {
            for response in responses {
                let (mut socket, _) = listener.accept().await.expect("accept");
                let mut buf = vec![0u8; 8 * 1024];
                let mut total = 0usize;
                while total < buf.len() {
                    let n = socket.read(&mut buf[total..]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                    if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let blob = String::from_utf8_lossy(&buf[..total]).to_string();
                let mut headers: Vec<(String, String)> = Vec::new();
                for line in blob.lines().skip(1) {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((name, value)) = line.split_once(':') {
                        headers.push((name.trim().to_string(), value.trim().to_string()));
                    }
                }
                captured_task.lock().unwrap().push(headers);
                let head = format!(
                    "{}\r\nContent-Length: {}\r\n\r\n",
                    response.head, response.content_length
                );
                let _ = socket.write_all(head.as_bytes()).await;
                let _ = socket.write_all(&response.body).await;
                let _ = socket.shutdown().await;
            }
        });
        (port, captured)
    }

    fn redirect_with_parsing(url: String, parsing: ResponseParsing) -> ReadRedirect {
        let physical_url_prefix = url.clone();
        ReadRedirect {
            request: HttpRequest {
                method: "GET".into(),
                url,
                headers: Vec::new(),
            },
            response_parsing: parsing,
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
            scope: RedirectScope {
                physical_url_prefix,
                operations: AccessOps {
                    read: true,
                    ..Default::default()
                },
                expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(60),
                credential: RedirectCredential::None,
            },
            audit_id: String::new(),
            policy_epoch: 0,
        }
    }

    fn if_match_header(headers: &[(String, String)]) -> Option<&str> {
        headers
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case("if-match"))
            .map(|(_, v)| v.as_str())
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_rejects_strong_validator_mismatch_before_returning_a_stream() {
        for status in ["200 OK", "206 Partial Content"] {
            for header in ["x-goog-generation", "ETag"] {
                let value = if header == "ETag" { "\"2\"" } else { "2" };
                let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                    head: format!(
                        "HTTP/1.1 {status}\r\n{header}: {value}\r\nContent-Range: bytes 0-4/5"
                    ),
                    body: b"newer".to_vec(),
                    content_length: 5,
                }])
                .await;
                let redirect = redirect_with_parsing(
                    format!("http://127.0.0.1:{port}/object"),
                    ResponseParsing {
                        etag_header: Some(header.into()),
                        etag_strength: EtagStrength::Strong,
                        ..ResponseParsing::default()
                    },
                );
                let error = follow_read_redirect_streaming(
                    Url::parse("mock://object").unwrap(),
                    &redirect,
                    Some("1"),
                    None,
                    &retry::RetryConfig::default(),
                    None,
                )
                .await
                .err()
                .expect("a mismatched pin must fail before a body stream is returned");
                assert_eq!(error.code(), ErrorCode::PreconditionFailed);
                assert_eq!(
                    error.context(),
                    Some(&ErrorContext::Identity {
                        new_etag: Some("2".into()),
                    })
                );
                assert!(error.to_string().contains(header));
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_rejects_missing_or_empty_strong_validator_before_returning_a_stream() {
        for status in ["200 OK", "206 Partial Content"] {
            for header in ["x-goog-generation", "x-object-version"] {
                for wire_header in [
                    String::new(),
                    format!("\r\n{header}:"),
                    format!("\r\n{header}: \t "),
                ] {
                    let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                        head: format!(
                            "HTTP/1.1 {status}{wire_header}\r\nContent-Range: bytes 0-4/5"
                        ),
                        body: b"newer".to_vec(),
                        content_length: 5,
                    }])
                    .await;
                    let redirect = redirect_with_parsing(
                        format!("http://127.0.0.1:{port}/object"),
                        ResponseParsing {
                            etag_header: Some(header.into()),
                            etag_strength: EtagStrength::Strong,
                            ..ResponseParsing::default()
                        },
                    );
                    let error = follow_read_redirect_streaming(
                        Url::parse("mock://object").unwrap(),
                        &redirect,
                        Some("1"),
                        None,
                        &retry::RetryConfig::default(),
                        None,
                    )
                    .await
                    .err()
                    .expect(
                        "a missing or empty validator must fail before returning a body stream",
                    );
                    assert_eq!(error.code(), ErrorCode::PreconditionFailed);
                    assert_eq!(
                        error.context(),
                        Some(&ErrorContext::Identity { new_etag: None })
                    );
                    assert!(error.to_string().contains(header));
                }
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_accepts_matching_or_undeclared_strong_validators() {
        use futures::StreamExt;

        let cases = [
            (
                Some("x-goog-generation"),
                EtagStrength::Strong,
                "x-goog-generation: 2",
                Some("2"),
            ),
            // Custom validator values and pins tolerate whitespace and quotes.
            (
                Some("X-Goog-Generation"),
                EtagStrength::Strong,
                "x-goog-generation: \"2\"",
                Some("  \"2\"  "),
            ),
            // HTTP ETags use the wire normalizer on both sides.
            (
                Some("etag"),
                EtagStrength::Unspecified,
                "ETag: \"2\"",
                Some("2"),
            ),
            (Some("etag"), EtagStrength::Weak, "ETag: \"2\"", Some("2")),
            (
                Some("ETag"),
                EtagStrength::Strong,
                "etag: \"2\"",
                Some("W/\"2\""),
            ),
            (
                Some("etag"),
                EtagStrength::Strong,
                "ETag: W/\"2\"",
                Some("2"),
            ),
            // Unpinned reads do not require the declared header.
            (Some("etag"), EtagStrength::Unspecified, "ETag: \"2\"", None),
            (
                Some("x-goog-generation"),
                EtagStrength::Strong,
                "etag: \"2\"",
                None,
            ),
            (
                Some("x-goog-generation"),
                EtagStrength::Strong,
                "x-goog-generation:",
                None,
            ),
            // Producer declarations and the caller's pin gate the comparison.
            (
                None,
                EtagStrength::Strong,
                "x-goog-generation: 2",
                Some("1"),
            ),
            (
                Some("x-goog-generation"),
                EtagStrength::Unspecified,
                "x-goog-generation: 2",
                Some("1"),
            ),
            (
                Some("x-goog-generation"),
                EtagStrength::Weak,
                "x-goog-generation: 2",
                Some("1"),
            ),
            (
                Some("x-goog-generation"),
                EtagStrength::Strong,
                "x-goog-generation: 2",
                None,
            ),
        ];
        for (etag_header, etag_strength, wire_header, pin) in cases {
            let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                head: format!("HTTP/1.1 200 OK\r\n{wire_header}"),
                body: b"bytes".to_vec(),
                content_length: 5,
            }])
            .await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing {
                    etag_header: etag_header.map(str::to_owned),
                    etag_strength,
                    ..ResponseParsing::default()
                },
            );
            let mut result = follow_read_redirect_streaming(
                Url::parse("mock://object").unwrap(),
                &redirect,
                pin,
                None,
                &retry::RetryConfig::default(),
                None,
            )
            .await
            .expect("matching or inapplicable validator permits the read");
            let mut body = Vec::new();
            while let Some(frame) = result.stream.next().await {
                body.extend_from_slice(&frame.expect("body frame"));
            }
            assert_eq!(body, b"bytes");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_rejects_strong_wire_etag_before_returning_a_stream() {
        for status in ["200 OK", "206 Partial Content"] {
            for declaration in [EtagStrength::Unspecified, EtagStrength::Strong] {
                let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                    head: format!(
                        "HTTP/1.1 {status}\r\neTaG: \"other\"\r\nContent-Range: bytes 0-4/5"
                    ),
                    body: b"bytes".to_vec(),
                    content_length: 5,
                }])
                .await;
                let redirect = redirect_with_parsing(
                    format!("http://127.0.0.1:{port}/object"),
                    ResponseParsing {
                        etag_strength: declaration,
                        ..ResponseParsing::default()
                    },
                );
                let error = follow_read_redirect_streaming(
                    Url::parse("mock://object").unwrap(),
                    &redirect,
                    Some("pin"),
                    None,
                    &retry::RetryConfig::default(),
                    None,
                )
                .await
                .err()
                .expect("a strong wire ETag mismatch must fail before returning a body stream");
                assert_eq!(error.code(), ErrorCode::PreconditionFailed);
                assert_eq!(
                    error.context(),
                    Some(&ErrorContext::Identity {
                        new_etag: Some("other".into()),
                    })
                );
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_with_explicit_weak_declaration_retains_the_wire_etag() {
        use futures::StreamExt;

        for status in ["200 OK", "206 Partial Content"] {
            let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                head: format!("HTTP/1.1 {status}\r\neTaG: \"other\"\r\nContent-Range: bytes 0-4/5"),
                body: b"bytes".to_vec(),
                content_length: 5,
            }])
            .await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing {
                    etag_strength: EtagStrength::Weak,
                    ..ResponseParsing::default()
                },
            );
            let mut result = follow_read_redirect_streaming(
                Url::parse("mock://object").unwrap(),
                &redirect,
                Some("pin"),
                None,
                &retry::RetryConfig::default(),
                None,
            )
            .await
            .expect("an explicit Weak declaration opts out of pin comparison only");
            assert_eq!(result.info.etag.as_deref(), Some("other"));
            assert_eq!(result.info.etag_strength, EtagStrength::Strong);
            let mut body = Vec::new();
            while let Some(frame) = result.stream.next().await {
                body.extend_from_slice(&frame.expect("body frame"));
            }
            assert_eq!(body, b"bytes");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_does_not_compare_weak_or_missing_wire_etags() {
        use futures::StreamExt;

        for wire_header in [
            "\r\nETag: W/\"other\"",
            "",
            "\r\nETag:",
            "\r\nETag: \t ",
            "\r\nETag: other",
            // The shared normalizer classifies a quoted empty token as
            // Unspecified, so it does not participate in pin comparison.
            "\r\nETag: \"\"",
        ] {
            for declaration in [EtagStrength::Unspecified, EtagStrength::Strong] {
                let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                    head: format!("HTTP/1.1 200 OK{wire_header}"),
                    body: b"bytes".to_vec(),
                    content_length: 5,
                }])
                .await;
                let redirect = redirect_with_parsing(
                    format!("http://127.0.0.1:{port}/object"),
                    ResponseParsing {
                        etag_strength: declaration,
                        ..ResponseParsing::default()
                    },
                );
                let mut result = follow_read_redirect_streaming(
                    Url::parse("mock://object").unwrap(),
                    &redirect,
                    Some("pin"),
                    None,
                    &retry::RetryConfig::default(),
                    None,
                )
                .await
                .expect("only a strong wire ETag participates in the comparison");
                let mut body = Vec::new();
                while let Some(frame) = result.stream.next().await {
                    body.extend_from_slice(&frame.expect("body frame"));
                }
                assert_eq!(body, b"bytes");
            }
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn pinned_read_preserves_http_error_mapping() {
        for (status, pin, expected) in [
            (
                "412 Precondition Failed",
                Some("1"),
                ErrorCode::PreconditionFailed,
            ),
            (
                "412 Precondition Failed",
                None,
                ErrorCode::PreconditionFailed,
            ),
            ("404 Not Found", Some("1"), ErrorCode::NotFound),
            ("404 Not Found", None, ErrorCode::NotFound),
        ] {
            let (port, _) = spawn_scripted_server(vec![ScriptedResponse {
                head: format!("HTTP/1.1 {status}\r\nx-goog-generation: 2"),
                body: Vec::new(),
                content_length: 0,
            }])
            .await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing {
                    etag_header: Some("x-goog-generation".into()),
                    etag_strength: EtagStrength::Strong,
                    ..ResponseParsing::default()
                },
            );
            let error = follow_read_redirect_streaming(
                Url::parse("mock://object").unwrap(),
                &redirect,
                pin,
                None,
                &retry::RetryConfig::default(),
                None,
            )
            .await
            .err()
            .expect("non-success status must fail in the header phase");
            assert_eq!(error.code(), expected);
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn header_phase_uses_reminted_response_parsing() {
        use futures::StreamExt;

        let responses = vec![ScriptedResponse {
            head: "HTTP/1.1 200 OK\r\nx-object-version: generation-2".into(),
            body: b"fresh bytes".to_vec(),
            content_length: 11,
        }];
        let (port, _captured) = spawn_scripted_server(responses).await;
        let fresh_parsing = ResponseParsing {
            etag_header: Some("x-object-version".into()),
            ..ResponseParsing::default()
        };
        let fresh = redirect_with_parsing(
            format!("http://127.0.0.1:{port}/fresh"),
            fresh_parsing.clone(),
        );
        let mut stale = redirect_with_parsing(
            "http://127.0.0.1:1/stale".into(),
            ResponseParsing::default(),
        );
        stale.expires_at = std::time::UNIX_EPOCH;
        stale.scope.expires_at = std::time::UNIX_EPOCH;
        let mint: RedirectMint = Arc::new(move || {
            let fresh = fresh.clone();
            Box::pin(async move { Ok(fresh) })
        });

        let StreamedReadRedirect {
            mut stream,
            info,
            effective_redirect,
            ..
        } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &stale,
            None,
            None,
            &retry::RetryConfig::default(),
            Some(mint),
        )
        .await
        .expect("expired redirect is re-minted");
        let mut body = Vec::new();
        while let Some(frame) = stream.next().await {
            body.extend_from_slice(&frame.expect("fresh body frame"));
        }

        assert_eq!(body, b"fresh bytes");
        assert_eq!(info.etag.as_deref(), Some("generation-2"));
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
        assert_eq!(effective_redirect.response_parsing, fresh_parsing);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initial_206_requires_single_range_alignment() {
        let cases = [
            (
                "HTTP/1.1 206 Partial Content".to_string(),
                "missing Content-Range",
            ),
            (
                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 0-9/200".to_string(),
                "shifted Content-Range",
            ),
            (
                "HTTP/1.1 206 Partial Content\r\n\
                 Content-Range: bytes 100-109/200\r\n\
                 Content-Type: multipart/byteranges; boundary=parts"
                    .to_string(),
                "multipart response",
            ),
        ];
        for (head, label) in cases {
            let (port, _captured) = spawn_scripted_server(vec![ScriptedResponse {
                head,
                body: vec![0; 10],
                content_length: 10,
            }])
            .await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing::default(),
            );
            let range = ByteRange {
                start: 100,
                end_inclusive: Some(109),
            };
            let error = follow_read_redirect_streaming(
                url::Url::parse("omni://server/object").unwrap(),
                &redirect,
                None,
                Some(&range),
                &retry::RetryConfig::default(),
                None,
            )
            .await
            .err()
            .unwrap_or_else(|| panic!("{label} must be rejected"));
            assert_eq!(error.code(), ErrorCode::Internal, "case: {label}");
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn initial_206_rejects_a_partially_satisfied_requested_range() {
        let (port, _captured) = spawn_scripted_server(vec![ScriptedResponse {
            head: "HTTP/1.1 206 Partial Content\r\n\
                   Content-Range: bytes 0-49/100"
                .into(),
            body: vec![0; 50],
            content_length: 50,
        }])
        .await;
        let redirect = redirect_with_parsing(
            format!("http://127.0.0.1:{port}/object"),
            ResponseParsing::default(),
        );
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(99),
        };

        let error = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .err()
        .expect("a short-satisfied 206 must fail at the header phase");

        assert_eq!(error.code(), ErrorCode::Internal);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn chunked_206_clean_eof_before_declared_end_is_an_error_frame() {
        use futures::StreamExt;

        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let port = listener.local_addr().expect("local_addr").port();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.expect("accept");
            let mut request = vec![0u8; 4096];
            let _ = socket.read(&mut request).await;
            socket
                .write_all(
                    b"HTTP/1.1 206 Partial Content\r\n\
                      Content-Range: bytes 0-99/100\r\n\
                      Transfer-Encoding: chunked\r\n\r\n\
                      32\r\n00000000000000000000000000000000000000000000000000\r\n0\r\n\r\n",
                )
                .await
                .expect("write response");
        });
        let redirect = redirect_with_parsing(
            format!("http://127.0.0.1:{port}/object"),
            ResponseParsing::default(),
        );
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(99),
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .expect("headers describe the requested span");

        let mut error = None;
        while let Some(frame) = stream.next().await {
            if let Err(stream_error) = frame {
                error = Some(stream_error);
                break;
            }
        }

        assert_eq!(
            error.expect("clean short EOF must surface an error").code(),
            ErrorCode::Transient
        );
    }

    /// An initial `206` that fails mid-body, resumed with a
    /// full-body `200`, must deliver the requested range exactly — no
    /// re-emitted (duplicate) prefix bytes AND the upper bound honored even
    /// though the first response's 206 turned the outer range filter OFF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_200_after_206_honors_upper_bound_without_duplicates() {
        use futures::StreamExt;
        // Object bytes are position-encoded so any duplicate/overrun is visible.
        let object: Vec<u8> = (0u16..300).map(|i| i as u8).collect();
        let parsing = ResponseParsing {
            etag_header: Some("etag".into()),
            ..ResponseParsing::default()
        };
        let responses = vec![
            // 206 for bytes 100-199, but only 50 bytes are sent before the
            // socket closes → mid-stream error → resume.
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 100-199/300\r\nETag: \"v1\""
                    .into(),
                body: object[100..150].to_vec(),
                content_length: 100,
            },
            // Resume answered with a FULL-BODY 200 (origin ignored Range).
            // Without the internal upper bound this would stream to EOF.
            ScriptedResponse {
                head: "HTTP/1.1 200 OK\r\nETag: \"v1\"".into(),
                body: object.clone(),
                content_length: object.len(),
            },
        ];
        let (port, _captured) = spawn_scripted_server(responses).await;
        let redirect = redirect_with_parsing(format!("http://127.0.0.1:{port}/object"), parsing);
        let range = ByteRange {
            start: 100,
            end_inclusive: Some(199),
        };
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry_cfg,
            None,
        )
        .await
        .expect("header phase succeeds on the initial 206");
        let mut bytes = Vec::new();
        while let Some(frame) = stream.next().await {
            bytes.extend_from_slice(&frame.expect("no error frame"));
        }
        assert_eq!(
            bytes,
            object[100..200].to_vec(),
            "delivered bytes must equal the requested range exactly — no duplicated \
             prefix, no run past the upper bound",
        );
    }

    /// A replay of a longer object, even under the same strong ETag, is refused
    /// before any of its bytes reach the caller.
    #[tokio::test]
    async fn oversized_replays_of_another_length_are_object_modified() {
        use futures::StreamExt;

        let range = ByteRange {
            start: 1,
            end_inclusive: Some(7),
        };
        for (status, body) in [
            ("200 OK", b"abcdefXYZ".as_slice()),
            (
                "206 Partial Content\r\nContent-Range: bytes 3-7/9",
                b"defXY".as_slice(),
            ),
        ] {
            let (port, captured) = spawn_scripted_server(vec![
                ScriptedResponse {
                    head:
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 1-5/6\r\nETag: \"v1\""
                            .into(),
                    body: b"bc".to_vec(),
                    content_length: 5,
                },
                ScriptedResponse {
                    head: format!("HTTP/1.1 {status}\r\nETag: \"v1\""),
                    body: body.to_vec(),
                    content_length: body.len(),
                },
            ])
            .await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing::default(),
            );
            let mut read = follow_read_redirect_streaming(
                Url::parse("mock://object").unwrap(),
                &redirect,
                None,
                Some(&range),
                &retry::RetryConfig::default(),
                None,
            )
            .await
            .unwrap();
            let mut bytes = Vec::new();
            let error = loop {
                match read
                    .stream
                    .next()
                    .await
                    .expect("the read must not end cleanly")
                {
                    Ok(chunk) => bytes.extend_from_slice(&chunk),
                    Err(error) => break error,
                }
            };
            assert_eq!(bytes, b"bc", "{status}");
            assert_eq!(error.code(), ErrorCode::ObjectModified, "{status}: {error}");
            let requests = captured.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(if_match_header(&requests[1]), Some("\"v1\""));
        }
    }

    /// A resume 206 whose `Content-Range` is missing (or malformed) can't
    /// prove its byte alignment, so it must be rejected — never spliced onto
    /// `from`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_206_missing_content_range_is_rejected() {
        use futures::StreamExt;
        let object: Vec<u8> = (0u16..100).map(|i| i as u8).collect();
        let parsing = ResponseParsing {
            etag_header: Some("etag".into()),
            ..ResponseParsing::default()
        };
        let responses = vec![
            // Initial 206 for 0-99, but only 50 bytes before the socket closes
            // → mid-stream error → resume from byte 50.
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 0-99/100\r\nETag: \"v1\""
                    .into(),
                body: object[0..50].to_vec(),
                content_length: 100,
            },
            // Resume answered with a 206 that OMITS Content-Range → unverifiable.
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\nETag: \"v1\"".into(),
                body: object[50..100].to_vec(),
                content_length: 50,
            },
        ];
        let (port, _captured) = spawn_scripted_server(responses).await;
        let redirect = redirect_with_parsing(format!("http://127.0.0.1:{port}/object"), parsing);
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(99),
        };
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry_cfg,
            None,
        )
        .await
        .expect("header phase succeeds on the initial 206");
        let mut saw_error = false;
        let mut delivered = Vec::new();
        while let Some(frame) = stream.next().await {
            match frame {
                Ok(chunk) => delivered.extend_from_slice(&chunk),
                Err(_) => {
                    saw_error = true;
                    break;
                }
            }
        }
        assert!(
            saw_error,
            "a resume 206 with a missing Content-Range must error, not splice a body"
        );
        assert!(
            delivered.len() <= 50,
            "no misaligned bytes may be spliced past the verified 50-byte prefix (got {})",
            delivered.len()
        );
    }

    /// Combining partial responses needs a strong validator (RFC 9110
    /// §15.3.7.3). A single stream whose only validator is a weak `ETag` or
    /// a custom header its producer did not declare `Strong` surfaces the
    /// interruption instead of splicing a suffix it cannot tie to the prefix.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn weak_and_unspecified_validators_do_not_resume_a_single_stream() {
        use futures::StreamExt;

        let cases = [
            (
                "weak standard etag",
                ResponseParsing {
                    etag_header: Some("etag".into()),
                    ..ResponseParsing::default()
                },
                "ETag: W/\"v1\"",
                EtagStrength::Weak,
            ),
            (
                "unspecified custom validator",
                ResponseParsing {
                    etag_header: Some("x-object-version".into()),
                    ..ResponseParsing::default()
                },
                "x-object-version: v1",
                EtagStrength::Unspecified,
            ),
        ];

        for (label, parsing, validator_header, expected_strength) in cases {
            let object: Vec<u8> = (0u16..100).map(|i| i as u8).collect();
            let responses = vec![
                ScriptedResponse {
                    head: format!(
                        "HTTP/1.1 206 Partial Content\r\n\
                         Content-Range: bytes 0-99/100\r\n{validator_header}"
                    ),
                    body: object[..50].to_vec(),
                    content_length: 100,
                },
                ScriptedResponse {
                    head: format!(
                        "HTTP/1.1 206 Partial Content\r\n\
                         Content-Range: bytes 50-99/100\r\n{validator_header}"
                    ),
                    body: object[50..].to_vec(),
                    content_length: 50,
                },
            ];
            let (port, captured) = spawn_scripted_server(responses).await;
            let redirect =
                redirect_with_parsing(format!("http://127.0.0.1:{port}/object"), parsing);
            let range = ByteRange {
                start: 0,
                end_inclusive: Some(99),
            };
            let retry_cfg = retry::RetryConfig {
                initial_delay_ms: 1,
                max_delay_ms: 5,
                max_attempts: 3,
            };
            let StreamedReadRedirect {
                mut stream, info, ..
            } = follow_read_redirect_streaming(
                url::Url::parse("omni://server/object").unwrap(),
                &redirect,
                None,
                Some(&range),
                &retry_cfg,
                None,
            )
            .await
            .unwrap_or_else(|error| panic!("{label}: initial response failed: {error}"));
            assert_eq!(info.etag_strength, expected_strength, "case: {label}");

            let mut bytes = Vec::new();
            let mut error = None;
            while let Some(frame) = stream.next().await {
                match frame {
                    Ok(chunk) => bytes.extend_from_slice(&chunk),
                    Err(stream_error) => {
                        error = Some(stream_error);
                        break;
                    }
                }
            }
            assert_eq!(bytes, object[..50], "case: {label}");
            assert_eq!(
                error
                    .unwrap_or_else(|| panic!("{label}: the interruption must surface"))
                    .code(),
                ErrorCode::Transient,
                "case: {label}"
            );
            assert_eq!(
                captured.lock().unwrap().len(),
                1,
                "{label}: no resume request may be sent"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_missing_original_validator_is_rejected() {
        use futures::StreamExt;
        let object: Vec<u8> = (0u16..100).map(|i| i as u8).collect();
        let parsing = ResponseParsing {
            etag_header: Some("x-object-version".into()),
            etag_strength: EtagStrength::Strong,
            ..ResponseParsing::default()
        };
        let responses = vec![
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 0-99/100\r\n\
                       x-object-version: v1"
                    .into(),
                body: object[..50].to_vec(),
                content_length: 100,
            },
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 50-99/100"
                    .into(),
                body: object[50..].to_vec(),
                content_length: 50,
            },
        ];
        let (port, _captured) = spawn_scripted_server(responses).await;
        let redirect = redirect_with_parsing(format!("http://127.0.0.1:{port}/object"), parsing);
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(99),
        };
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry_cfg,
            None,
        )
        .await
        .expect("initial response headers are valid");
        let mut error = None;
        while let Some(frame) = stream.next().await {
            if let Err(stream_error) = frame {
                error = Some(stream_error);
                break;
            }
        }

        assert_eq!(
            error.expect("resume must fail closed").code(),
            ErrorCode::ObjectModified
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_412_after_delivered_bytes_is_object_modified() {
        use futures::StreamExt;

        let object: Vec<u8> = (0u8..100).collect();
        let (port, captured) = spawn_scripted_server(vec![
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 0-99/100\r\nETag: \"v1\""
                    .into(),
                body: object[..50].to_vec(),
                content_length: 100,
            },
            ScriptedResponse {
                head: "HTTP/1.1 412 Precondition Failed".into(),
                body: Vec::new(),
                content_length: 0,
            },
        ])
        .await;
        let redirect = redirect_with_parsing(
            format!("http://127.0.0.1:{port}/object"),
            ResponseParsing {
                etag_header: Some("etag".into()),
                ..ResponseParsing::default()
            },
        );
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(99),
        };
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let StreamedReadRedirect { mut stream, .. } = follow_read_redirect_streaming(
            url::Url::parse("s3://bucket/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry_cfg,
            None,
        )
        .await
        .expect("the initial response opens the stream");
        let mut delivered = Vec::new();
        let error = loop {
            match stream.next().await.expect("resume must yield an error") {
                Ok(bytes) => delivered.extend_from_slice(&bytes),
                Err(error) => break error,
            }
        };

        assert_eq!(delivered, object[..50], "the prefix is already delivered");
        assert_eq!(error.code(), ErrorCode::ObjectModified);
        assert!(
            stream.next().await.is_none(),
            "the stream error is terminal"
        );
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 2, "a resume refusal is not retried");
        assert_eq!(if_match_header(&captured[1]), Some("\"v1\""));
        assert_eq!(
            header_value(&captured[1], Some("range")),
            Some("bytes=50-99")
        );
    }

    /// A strong wire `ETag` admits resume even when the configured custom
    /// validator is unspecified. The resume `If-Match` must carry that real
    /// HTTP `ETag`, never the opaque SPI validator. A GCS-style backend maps
    /// `x-goog-generation` to `ObjectInfo.etag`; sending that as `If-Match`
    /// 412s every resume.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn resume_if_match_uses_http_etag_not_opaque_validator() {
        use futures::StreamExt;
        let object: Vec<u8> = (0u16..100).map(|i| i as u8).collect();
        // Validator (SPI etag) is the GCS generation; the real wire ETag is
        // a separate opaque token.
        let parsing = ResponseParsing {
            etag_header: Some("x-goog-generation".into()),
            ..ResponseParsing::default()
        };
        let responses = vec![
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 0-99/100\r\n\
                       x-goog-generation: 1600000000000001\r\nETag: \"realwiretag\""
                    .into(),
                body: object[0..50].to_vec(),
                content_length: 100,
            },
            ScriptedResponse {
                head: "HTTP/1.1 206 Partial Content\r\n\
                       Content-Range: bytes 50-99/100\r\n\
                       x-goog-generation: 1600000000000001\r\nETag: \"realwiretag\""
                    .into(),
                body: object[50..100].to_vec(),
                content_length: 50,
            },
        ];
        let (port, captured) = spawn_scripted_server(responses).await;
        let redirect = redirect_with_parsing(format!("http://127.0.0.1:{port}/object"), parsing);
        let range = ByteRange {
            start: 0,
            end_inclusive: Some(99),
        };
        let retry_cfg = retry::RetryConfig {
            initial_delay_ms: 1,
            max_delay_ms: 5,
            max_attempts: 3,
        };
        let StreamedReadRedirect {
            mut stream, info, ..
        } = follow_read_redirect_streaming(
            url::Url::parse("omni://server/object").unwrap(),
            &redirect,
            None,
            Some(&range),
            &retry_cfg,
            None,
        )
        .await
        .expect("header phase ok");
        assert_eq!(info.etag.as_deref(), Some("1600000000000001"));
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
        let mut bytes = Vec::new();
        while let Some(frame) = stream.next().await {
            bytes.extend_from_slice(&frame.expect("no error frame"));
        }
        assert_eq!(bytes, object, "the resume must reassemble the full range");
        let captured = captured.lock().unwrap();
        assert_eq!(captured.len(), 2, "exactly one resume connection");
        let resume_if_match = if_match_header(&captured[1]).expect("resume must carry an If-Match");
        assert_eq!(
            resume_if_match, "\"realwiretag\"",
            "resume If-Match must be the real HTTP ETag",
        );
        assert!(
            !resume_if_match.contains("1600000000000001"),
            "resume must NOT send the opaque SPI validator (generation) as If-Match; got {resume_if_match:?}",
        );
    }

    fn truncated_response(head: &str) -> ScriptedResponse {
        ScriptedResponse {
            head: format!("HTTP/1.1 200 OK{head}"),
            body: b"abc".to_vec(),
            content_length: 6,
        }
    }

    fn remaining_response(head: &str) -> ScriptedResponse {
        ScriptedResponse {
            head: format!("HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 3-5/6{head}"),
            body: b"def".to_vec(),
            content_length: 3,
        }
    }

    async fn read_scripted_body(
        redirect: &ReadRedirect,
        mint: Option<RedirectMint>,
    ) -> (Vec<u8>, Option<Error>) {
        use futures::StreamExt;
        let mut read = follow_read_redirect_streaming(
            Url::parse("mock://object").unwrap(),
            redirect,
            None,
            None,
            &retry::RetryConfig {
                max_attempts: 1,
                ..Default::default()
            },
            mint,
        )
        .await
        .expect("initial response opens the stream");
        let mut bytes = Vec::new();
        while let Some(frame) = read.stream.next().await {
            match frame {
                Ok(chunk) => bytes.extend_from_slice(&chunk),
                Err(error) => return (bytes, Some(error)),
            }
        }
        (bytes, None)
    }

    #[tokio::test]
    async fn declared_strong_etag_guards_resume_across_redirect_generations() {
        let declared = "  \"backend identity\"  ";
        for replacement_etag in [None, Some(declared), Some(declared.trim())] {
            let mut responses = vec![truncated_response("")];
            if replacement_etag.is_some() {
                responses.push(ScriptedResponse {
                    head: "HTTP/1.1 403 Forbidden".into(),
                    body: Vec::new(),
                    content_length: 0,
                });
            }
            responses.push(remaining_response(""));
            let (port, captured) = spawn_scripted_server(responses).await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing {
                    declared_etag: Some(declared.into()),
                    etag_strength: EtagStrength::Strong,
                    ..Default::default()
                },
            );
            let mint = replacement_etag.map(|etag| -> RedirectMint {
                let mut fresh = redirect.clone();
                fresh.response_parsing.declared_etag = Some(etag.into());
                Arc::new(move || {
                    let fresh = fresh.clone();
                    Box::pin(async move { Ok(fresh) })
                })
            });
            let (bytes, error) = read_scripted_body(&redirect, mint).await;
            if replacement_etag.is_some_and(|etag| etag != declared) {
                assert_eq!(error.unwrap().code(), ErrorCode::ObjectModified);
                assert_eq!(bytes, b"abc");
            } else {
                assert!(error.is_none(), "{error:?}");
                assert_eq!(bytes, b"abcdef");
            }
            let requests = captured.lock().unwrap();
            assert_eq!(
                requests.len(),
                2 + usize::from(replacement_etag == Some(declared))
            );
            for request in &requests[1..] {
                assert_eq!(header_value(request, Some("range")), Some("bytes=3-"));
                assert_eq!(if_match_header(request), None);
            }
        }
    }

    #[tokio::test]
    async fn declared_strong_etag_resume_requires_the_missing_bytes() {
        for (status, body) in [
            ("204 No Content", b"".as_slice()),
            ("201 Created", b"abcdef".as_slice()),
            ("200 OK", b"abc".as_slice()),
            (
                "206 Partial Content\r\nContent-Range: bytes 3-3/4",
                b"d".as_slice(),
            ),
        ] {
            let (port, captured) = spawn_scripted_server(vec![
                truncated_response(""),
                ScriptedResponse {
                    head: format!("HTTP/1.1 {status}"),
                    body: body.to_vec(),
                    content_length: body.len(),
                },
            ])
            .await;
            let redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing {
                    declared_etag: Some("backend identity".into()),
                    etag_strength: EtagStrength::Strong,
                    ..Default::default()
                },
            );
            let (bytes, error) = read_scripted_body(&redirect, None).await;
            let requests = captured.lock().unwrap();
            assert_eq!(requests.len(), 2);
            assert_eq!(header_value(&requests[1], Some("range")), Some("bytes=3-"));
            assert_eq!(if_match_header(&requests[1]), None);
            let error = error.unwrap_or_else(|| panic!("{status} ended cleanly with {bytes:?}"));
            assert!(matches!(
                error.code(),
                ErrorCode::Transient | ErrorCode::ObjectModified
            ));
            if status.starts_with("206") {
                assert!(bytes == b"abc" || bytes == b"abcd");
            } else {
                assert_eq!(bytes, b"abc");
            }
        }
    }

    #[tokio::test]
    async fn last_modified_guards_resume_only_when_strong_and_repeated() {
        let modified = "Sun, 06 Nov 1994 08:47:00 GMT";
        let two_minutes_later = "Sun, 06 Nov 1994 08:49:00 GMT";
        let ten_seconds_later = "Sun, 06 Nov 1994 08:47:10 GMT";
        for (date, repeated, expected_error) in [
            (two_minutes_later, modified, None),
            (
                two_minutes_later,
                ten_seconds_later,
                Some(ErrorCode::ObjectModified),
            ),
            (ten_seconds_later, modified, Some(ErrorCode::Transient)),
        ] {
            let (port, captured) = spawn_scripted_server(vec![
                truncated_response(&format!("\r\nLast-Modified: {modified}\r\nDate: {date}")),
                remaining_response(&format!("\r\nLast-Modified: {repeated}")),
            ])
            .await;
            let mut redirect = redirect_with_parsing(
                format!("http://127.0.0.1:{port}/object"),
                ResponseParsing::default(),
            );
            // The follower replaces the redirect's condition on a guarded range.
            redirect
                .request
                .headers
                .push(("If-Unmodified-Since".into(), two_minutes_later.into()));
            let (bytes, error) = read_scripted_body(&redirect, None).await;
            assert_eq!(error.as_ref().map(Error::code), expected_error);
            let requests = captured.lock().unwrap();
            if expected_error.is_some() {
                assert_eq!(bytes, b"abc");
            } else {
                assert_eq!(bytes, b"abcdef");
            }
            if date == ten_seconds_later {
                assert!(error.unwrap().to_string().contains("no response validator"));
                assert_eq!(requests.len(), 1);
            } else {
                assert_eq!(requests.len(), 2);
                assert_eq!(header_value(&requests[1], Some("range")), Some("bytes=3-"));
                let conditions: Vec<_> = requests[1]
                    .iter()
                    .filter(|(name, _)| name.eq_ignore_ascii_case("if-unmodified-since"))
                    .map(|(_, value)| value.as_str())
                    .collect();
                assert_eq!(conditions, [modified]);
            }
        }
    }

    #[tokio::test]
    async fn concurrent_range_rejections_share_one_remint() {
        let stale = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = redirect_with_identity(
            format!("http://{}/stale", stale.local_addr().unwrap()),
            "object-a",
        );
        let reject_both = async {
            // Neither request gets headers until both sends are in flight.
            let (first, _) = stale.accept().await.unwrap();
            let (second, _) = stale.accept().await.unwrap();
            for mut socket in [first, second] {
                let mut headers = Vec::new();
                while !headers.ends_with(b"\r\n\r\n") {
                    headers.push(socket.read_u8().await.unwrap());
                }
                socket
                    .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            }
        };
        let (port, captured) = spawn_scripted_server(vec![
            remaining_response("\r\nETag: v1"),
            remaining_response("\r\nETag: v1"),
        ])
        .await;
        let fresh = redirect_with_identity(format!("http://127.0.0.1:{port}/fresh"), "object-a");
        let mint: RedirectMint = Arc::new(move || {
            let fresh = fresh.clone();
            Box::pin(async move { Ok(fresh) })
        });
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(reqwest::header::ETAG, "v1".parse().unwrap());
        let ctx = ResumeContext {
            transport: RedirectTransport::shared_direct().clone(),
            original: RedirectResource::new(&redirect),
            redirect: Arc::new(LiveRedirect::new(redirect)),
            mint: Some(mint),
            retry_cfg: retry::RetryConfig {
                max_attempts: 1,
                ..Default::default()
            },
            guard: PartGuard::from_response(&headers, None, Some("object-a")),
            requested_end: None,
            total: None,
            idempotent: true,
        };
        let range = ByteRange {
            start: 3,
            end_inclusive: None,
        };
        let ((), first, second) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(
                reject_both,
                ranged_response(&ctx, &range, None),
                ranged_response(&ctx, &range, None)
            )
        })
        .await
        .expect("both sends proceed while their headers are pending");
        first.expect("first range succeeds");
        second.expect("second range succeeds");
        assert_eq!(ctx.redirect.generation.load(Ordering::Acquire), 1);
        assert_eq!(captured.lock().unwrap().len(), 2);
    }

    fn put_redirect(path: &std::path::Path) -> (HttpRequest, url::Url) {
        let url = url::Url::from_file_path(path).expect("file url");
        (
            HttpRequest {
                method: "PUT".into(),
                url: url.to_string(),
                headers: Vec::new(),
            },
            url,
        )
    }

    fn staging_leftovers(dir: &std::path::Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read_dir")
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|name| name.contains("ovstaging") || name.starts_with(".tmp"))
            .collect()
    }

    /// A destination that pre-exists as a symlink must NOT have its
    /// target truncated — the follower replaces the link with a regular file.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_streaming_does_not_truncate_symlink_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"SECRET-DO-NOT-TRUNCATE").expect("write secret");
        let dest = dir.path().join("dest");
        std::os::unix::fs::symlink(&secret, &dest).expect("symlink");

        let (request, url) = put_redirect(&dest);
        let stream = BodyStream::from_iter(vec![Ok(b"fresh-upload".to_vec())].into_iter());
        execute_file_streaming_request(&request, &url, stream)
            .await
            .expect("streaming PUT succeeds");

        assert_eq!(
            std::fs::read(&secret).expect("secret readable"),
            b"SECRET-DO-NOT-TRUNCATE",
            "the symlink target must be left completely untouched",
        );
        assert!(
            !std::fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink(),
            "the destination symlink must be replaced by a regular file",
        );
        assert_eq!(
            std::fs::read(&dest).expect("dest readable"),
            b"fresh-upload",
        );
        assert!(
            staging_leftovers(dir.path()).is_empty(),
            "no staging file may be left behind",
        );
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_buffered_does_not_truncate_symlink_target() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"SECRET-DO-NOT-TRUNCATE").expect("write secret");
        let dest = dir.path().join("dest");
        std::os::unix::fs::symlink(&secret, &dest).expect("symlink");

        let (request, url) = put_redirect(&dest);
        execute_file_redirect(&request, &url, b"fresh-upload")
            .await
            .expect("buffered PUT succeeds");

        assert_eq!(
            std::fs::read(&secret).expect("secret readable"),
            b"SECRET-DO-NOT-TRUNCATE",
        );
        assert!(
            !std::fs::symlink_metadata(&dest)
                .unwrap()
                .file_type()
                .is_symlink(),
        );
        assert_eq!(std::fs::read(&dest).unwrap(), b"fresh-upload");
        assert!(staging_leftovers(dir.path()).is_empty());
    }

    /// A short/errored body must leave the destination unchanged and
    /// remove the staging file (RAII cleanup).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_streaming_errored_body_leaves_destination_intact() {
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("dest");
        std::fs::write(&dest, b"ORIGINAL").expect("seed dest");

        let (request, url) = put_redirect(&dest);
        let stream = BodyStream::from_iter(
            vec![
                Ok(b"partial".to_vec()),
                Err(Error::new(ErrorCode::Transient, "boom")),
            ]
            .into_iter(),
        );
        let err = execute_file_streaming_request(&request, &url, stream)
            .await
            .expect_err("errored body must fail the PUT");
        assert_eq!(err.code(), ErrorCode::Transient);
        assert_eq!(
            std::fs::read(&dest).expect("dest readable"),
            b"ORIGINAL",
            "a failed streaming PUT must not disturb the existing destination",
        );
        assert!(
            staging_leftovers(dir.path()).is_empty(),
            "the RAII guard must remove the staged temp on error",
        );
    }

    /// Replacing an existing destination must preserve its mode (the
    /// atomic rename must not silently downgrade, e.g. `0600 -> 0644`). Seeded
    /// with `0640` — distinct from the `NamedTempFile` default (`0600`) — so the
    /// assertion fails unless the prior mode is actively copied onto the temp.
    #[cfg(unix)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn file_streaming_preserves_existing_destination_mode() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().expect("tempdir");
        let dest = dir.path().join("dest");
        std::fs::write(&dest, b"old").expect("seed dest");
        std::fs::set_permissions(&dest, std::fs::Permissions::from_mode(0o640))
            .expect("chmod 0640");

        let (request, url) = put_redirect(&dest);
        let stream = BodyStream::from_iter(vec![Ok(b"new-contents".to_vec())].into_iter());
        execute_file_streaming_request(&request, &url, stream)
            .await
            .expect("streaming PUT succeeds");

        assert_eq!(
            std::fs::read(&dest).expect("dest readable"),
            b"new-contents"
        );
        let mode = std::fs::metadata(&dest)
            .expect("dest metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(
            mode, 0o640,
            "the destination's existing mode must survive replacement"
        );
    }
}

#[cfg(test)]
mod mtime_range_tests {
    use super::*;

    #[test]
    fn out_of_range_instants_yield_none_instead_of_panicking() {
        // `SystemTime`'s `Add`/`Sub` panic on overflow and the seconds come from
        // an origin-controlled header, so the conversion must be total at both
        // extremes. Which instants are *representable* is platform-dependent —
        // a Unix-epoch `SystemTime` spans the whole `i64` second range, while
        // Windows' 1601-epoch `FILETIME` rejects far more — so this asserts
        // totality, and the `UnixSeconds` case below pins a hard `None`.
        let _ = system_time_from_unix(i64::MAX, u32::MAX);
        let _ = system_time_from_unix(i64::MIN, u32::MAX);
    }

    #[test]
    fn an_origin_controlled_iso8601_mtime_never_panics() {
        // Year 1000 is representable on a Unix-epoch `SystemTime` and not on
        // Windows' 1601-epoch `FILETIME`: either outcome is fine, panicking is
        // not.
        let parsed = parse_mtime("1000-01-01T00:00:00Z", MtimeFormat::Iso8601);
        if let Some(parsed) = parsed {
            assert!(parsed < UNIX_EPOCH);
        }
    }

    #[test]
    fn an_in_range_iso8601_mtime_round_trips() {
        let parsed = parse_mtime("2026-07-31T12:00:00Z", MtimeFormat::Iso8601)
            .expect("an in-range timestamp parses");
        assert_eq!(
            parsed
                .duration_since(UNIX_EPOCH)
                .expect("after the epoch")
                .as_secs(),
            1_785_499_200
        );
    }

    #[test]
    fn an_out_of_range_unix_seconds_mtime_yields_none() {
        assert_eq!(
            parse_mtime(&u64::MAX.to_string(), MtimeFormat::UnixSeconds),
            None
        );
    }
}

#[cfg(test)]
mod parallel_read_tests {
    use super::*;
    use futures::StreamExt;
    use ovstorage_plugin_test::{
        HANG_GUARD, ProxyMode, RangeFault, RangeOrigin, RangeOriginConfig, ScriptedForwardProxy,
    };
    use tokio::time::{sleep, timeout};

    const OBJECT: &[u8] = b"0123456789abcdefghijklmnopqrstuvwxyzABCD";
    const PART: u64 = 4;
    const SETTINGS: ParallelReadConfig = ParallelReadConfig {
        part_bytes: PART,
        max_in_flight: 3,
    };

    fn origin_config() -> RangeOriginConfig {
        RangeOriginConfig {
            object: Arc::new(OBJECT.to_vec()),
            etag: Some("v1".into()),
            bytes_per_tick: 1,
            tick: Duration::from_millis(5),
            ..Default::default()
        }
    }

    fn direct() -> RedirectTransport {
        RedirectTransport::with_parallel_reads(None, SETTINGS).unwrap()
    }

    async fn open(
        transport: &RedirectTransport,
        redirect: &ReadRedirect,
        mint: Option<RedirectMint>,
    ) -> ReadStream {
        follow_read_redirect_streaming_with_transport(
            transport,
            Url::parse("test://bucket/object").unwrap(),
            redirect,
            None,
            None,
            &retry::RetryConfig::NONE,
            mint,
        )
        .await
        .expect("open the initial response")
        .stream
    }

    async fn body(
        transport: &RedirectTransport,
        redirect: &ReadRedirect,
        mint: Option<RedirectMint>,
    ) -> Result<Vec<u8>> {
        let mut stream = open(transport, redirect, mint).await;
        let mut bytes = Vec::new();
        while let Some(chunk) = stream.next().await {
            bytes.extend_from_slice(&chunk?);
        }
        Ok(bytes)
    }

    fn mint(fresh: ReadRedirect) -> RedirectMint {
        Arc::new(move || {
            let fresh = fresh.clone();
            Box::pin(async move { Ok(fresh) })
        })
    }

    #[tokio::test]
    async fn ten_part_read_covers_the_suffix_once_with_bounded_overlap() {
        let origin = RangeOrigin::spawn(origin_config()).await;
        let redirect = redirect_to(origin.url("object"));
        assert_eq!(body(&direct(), &redirect, None).await.unwrap(), OBJECT);
        let peak = origin.max_in_flight_ranged();
        assert!((2..=3).contains(&peak), "peak ranged requests: {peak}");
        let requests = origin.requests();
        assert_eq!(requests[0].range, None);
        let mut ranges = Vec::new();
        for request in &requests[1..] {
            assert_eq!(request.header("if-match"), Some("\"v1\""));
            ranges.push(request.range.unwrap());
        }
        ranges.sort_unstable();
        let expected: Vec<_> = (1..10)
            .map(|part| (part * PART, Some((part + 1) * PART - 1)))
            .collect();
        assert_eq!(ranges, expected);
    }

    #[tokio::test]
    async fn concurrent_reads_share_the_origin_limit() {
        let origin = RangeOrigin::spawn(origin_config()).await;
        let transport = direct();
        let a = redirect_to(origin.url("a"));
        let b = redirect_to(origin.url("b"));
        let (first, second) = tokio::join!(body(&transport, &a, None), body(&transport, &b, None));
        assert_eq!(first.unwrap(), OBJECT);
        assert_eq!(second.unwrap(), OBJECT);
        assert_eq!(origin.ranged_request_count(), 18);
        let peak = origin.max_in_flight_ranged();
        assert!((2..=3).contains(&peak), "peak across both reads: {peak}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn admitted_parts_progress_while_another_part_reads_the_grant() {
        let origin = RangeOrigin::spawn(origin_config()).await;
        let redirect = redirect_to(origin.url("object"));
        let transport = direct();
        let slots = transport
            .parallel()
            .semaphore_for(&redirect_resource_url(&redirect));
        let held = slots
            .acquire_many_owned(SETTINGS.max_in_flight)
            .await
            .unwrap();
        let state = Arc::new(LiveRedirect::new(redirect));
        let mut parts = tokio::task::JoinSet::new();
        for part in 0..u64::from(SETTINGS.max_in_flight) {
            let transport = transport.clone();
            let state = state.clone();
            let mut send = Box::pin(async move {
                let range = ByteRange {
                    start: part * PART,
                    end_inclusive: Some((part + 1) * PART - 1),
                };
                let (response, _) = send_live_redirect(
                    &transport,
                    &state,
                    None,
                    &RouteAdmission::default(),
                    Some(&range),
                    None,
                    Some(&CancellationToken::new()),
                )
                .await
                .ok()
                .expect("range headers");
                let bytes = response.bytes().await.unwrap();
                assert_eq!(
                    &bytes[..],
                    &OBJECT[range.start as usize..(range.start + PART) as usize]
                );
            });
            // Each part snapshots the grant and queues at the occupied origin.
            assert!(futures::poll!(send.as_mut()).is_pending());
            parts.spawn(send);
        }

        let snapshot = state.grant.lock().await;
        drop(held);
        timeout(HANG_GUARD, async {
            while let Some(result) = parts.join_next().await {
                result.unwrap();
            }
        })
        .await
        .expect("admitted parts can use the same grant concurrently");
        drop(snapshot);
        assert_eq!(
            origin.ranged_request_count(),
            SETTINGS.max_in_flight as usize
        );
    }

    #[tokio::test]
    async fn one_part_or_absent_guard_needs_only_the_initial_request() {
        for config in [
            RangeOriginConfig {
                object: Arc::new(OBJECT[..PART as usize].to_vec()),
                ..origin_config()
            },
            RangeOriginConfig {
                etag: None,
                ..origin_config()
            },
        ] {
            let expected = config.object.clone();
            let origin = RangeOrigin::spawn(config).await;
            let redirect = redirect_to(origin.url("object"));
            assert_eq!(
                body(&direct(), &redirect, None).await.unwrap(),
                expected.as_slice()
            );
            assert_eq!(origin.requests().len(), 1);
            assert_eq!(origin.ranged_request_count(), 0);
        }
    }

    #[tokio::test]
    async fn strong_last_modified_guards_parts_when_etag_is_absent() {
        let modified = "Sun, 06 Nov 1994 08:47:00 GMT";
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            etag: None,
            last_modified: Some((modified.into(), "Sun, 06 Nov 1994 08:49:00 GMT".into())),
            ..origin_config()
        })
        .await;
        let redirect = redirect_to(origin.url("object"));
        assert_eq!(body(&direct(), &redirect, None).await.unwrap(), OBJECT);
        assert_eq!(origin.ranged_request_count(), 9);
        for request in &origin.requests()[1..] {
            assert_eq!(request.header("if-unmodified-since"), Some(modified));
            assert_eq!(request.header("if-match"), None);
        }
    }

    #[tokio::test]
    async fn a_probe_queued_behind_other_reads_can_still_split() {
        let part_bytes = 64 * 1024;
        let payload = Arc::new(OBJECT.repeat(16 * 1024));
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            object: payload.clone(),
            bytes_per_tick: 4096,
            tick: Duration::from_millis(2),
            ..origin_config()
        })
        .await;
        let redirect = redirect_to(origin.url("object"));
        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                part_bytes,
                ..SETTINGS
            },
        )
        .unwrap();
        let slots = transport
            .parallel()
            .semaphore_for(&redirect_resource_url(&redirect));
        let held = slots
            .acquire_many_owned(SETTINGS.max_in_flight)
            .await
            .unwrap();
        let mut stream = open(&transport, &redirect, None).await;
        let prefix = timeout(HANG_GUARD, stream.next())
            .await
            .expect("the initial response delivers bytes while every slot is occupied")
            .unwrap()
            .unwrap();
        assert!(!prefix.is_empty());
        assert_eq!(&prefix[..], &payload[..prefix.len()]);
        sleep(Duration::from_millis(2400)).await;
        assert_eq!(origin.ranged_request_count(), 0);
        drop(held);
        timeout(HANG_GUARD, async {
            while origin.ranged_request_count() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the queued probe keeps its place while the caller is parked");
        let mut received = prefix.to_vec();
        while let Some(chunk) = stream.next().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received.as_slice(), payload.as_slice());
        assert!(
            origin.ranged_request_count() > 1,
            "the accepted probe starts further ranges"
        );
    }

    #[tokio::test]
    async fn a_truncated_original_resumes_while_its_probe_is_queued() {
        use futures::TryStreamExt;

        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::TruncateAfterFirstByte(1)],
            ..origin_config()
        })
        .await;
        let redirect = redirect_to(origin.url("object"));
        let transport = direct();
        let _held = transport
            .parallel()
            .semaphore_for(&redirect_resource_url(&redirect))
            .acquire_many_owned(SETTINGS.max_in_flight)
            .await
            .unwrap();
        let read = follow_read_redirect_streaming_with_transport(
            &transport,
            Url::parse("test://bucket/object").unwrap(),
            &redirect,
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: None,
            }),
            &retry::RetryConfig::NONE,
            None,
        )
        .await
        .unwrap();
        let frames = timeout(HANG_GUARD, read.stream.try_collect::<Vec<_>>())
            .await
            .expect("the original stream resumes without waiting for a part slot")
            .unwrap();
        assert_eq!(frames.concat(), OBJECT);
        let requests = origin.requests();
        assert_eq!(requests.len(), 2);
        assert_eq!(requests[0].range, Some((0, None)));
        assert_eq!(requests[1].range, Some((1, None)));
        assert_eq!(requests[1].header("if-match"), Some("\"v1\""));
    }

    #[tokio::test]
    async fn throttled_probe_waits_then_retries_the_same_range_and_keeps_splitting() {
        use futures::TryStreamExt;

        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Throttle429OnPart(1)],
            stall_full_body_after: Some(PART as usize),
            ..origin_config()
        })
        .await;
        let read = follow_read_redirect_streaming_with_transport(
            &direct(),
            Url::parse("test://bucket/object").unwrap(),
            &redirect_to(origin.url("object")),
            None,
            None,
            &retry::RetryConfig {
                initial_delay_ms: 0,
                max_attempts: 2,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();
        let started = tokio::time::Instant::now();
        let frames = timeout(HANG_GUARD, read.stream.try_collect::<Vec<_>>())
            .await
            .expect("the retried range supplies the unread suffix")
            .unwrap();
        assert_eq!(frames.concat(), OBJECT);
        assert!(started.elapsed() >= Duration::from_secs(1));
        let requests = origin.requests();
        assert_eq!(requests[1].range, Some((PART, Some(2 * PART - 1))));
        assert_eq!(requests[2].range, requests[1].range);
        assert_eq!(
            origin.ranged_request_count(),
            OBJECT.len().div_ceil(PART as usize)
        );
        assert!((2..=3).contains(&origin.max_in_flight_ranged()));
    }

    #[tokio::test]
    async fn a_long_retry_after_on_the_probe_leaves_the_original_body_readable() {
        use futures::TryStreamExt;
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        let origin = ScriptedHttpServer::spawn_sequence(vec![
            Some(
                CannedHttpResponse::new("200 OK", std::str::from_utf8(OBJECT).unwrap())
                    .with_header("ETag", "\"v1\""),
            ),
            Some(
                CannedHttpResponse::new("429 Too Many Requests", "")
                    .with_header("Retry-After", "30"),
            ),
        ]);
        let read = follow_read_redirect_streaming_with_transport(
            &direct(),
            Url::parse("test://bucket/object").unwrap(),
            &redirect_to(format!("{}/object", origin.endpoint())),
            None,
            None,
            &retry::RetryConfig {
                max_attempts: 5,
                max_delay_ms: 30_000,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap();

        let frames = timeout(Duration::from_secs(8), read.stream.try_collect::<Vec<_>>())
            .await
            .expect("the caller can drain the original body during a long Retry-After")
            .unwrap();
        assert_eq!(frames.concat(), OBJECT);
        let requests = origin.requests();
        assert_eq!(requests.len(), 2);
        assert!(request_has_header(&requests[1], "range", "bytes=4-7"));
    }

    #[tokio::test]
    async fn refused_probe_keeps_the_initial_body() {
        for fault in [
            RangeFault::ServeFullBodyOnPart(1),
            RangeFault::Reject416OnPart(1),
            RangeFault::Reject400OnPart(1),
        ] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                faults: vec![fault],
                ..origin_config()
            })
            .await;
            let redirect = redirect_to(origin.url("object"));
            assert_eq!(body(&direct(), &redirect, None).await.unwrap(), OBJECT);
            let requests = origin.requests();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[0].range, None);
            assert_eq!(requests[1].range, Some((PART, Some(2 * PART - 1))));
        }
    }

    #[tokio::test]
    async fn exhausted_probe_retry_or_remint_finishes_on_the_original_response() {
        use futures::TryStreamExt;

        for refusal in [
            RangeFault::Forbid403OnPart,
            RangeFault::Unavailable503OnPart,
        ] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                faults: vec![refusal(1), refusal(2)],
                ..origin_config()
            })
            .await;
            let redirect = redirect_to(origin.url("object"));
            let read = follow_read_redirect_streaming_with_transport(
                &direct(),
                Url::parse("test://bucket/object").unwrap(),
                &redirect,
                None,
                None,
                &retry::RetryConfig {
                    initial_delay_ms: 0,
                    max_attempts: 2,
                    ..Default::default()
                },
                Some(mint(redirect.clone())),
            )
            .await
            .unwrap();
            assert_eq!(
                read.stream.try_collect::<Vec<_>>().await.unwrap().concat(),
                OBJECT
            );
            let requests = origin.requests();
            assert_eq!(requests.len(), 3);
            assert_eq!(requests[0].range, None);
            assert_eq!(requests[1].range, Some((PART, Some(2 * PART - 1))));
            assert_eq!(requests[2].range, requests[1].range);
        }
    }

    #[tokio::test]
    async fn truncated_prefix_resumes_to_the_boundary_only_if_the_probe_commits() {
        use ovstorage_plugin_test::scripted_http::{
            CannedHttpResponse, ScriptedHttpServer, request_has_header,
        };

        let part_len = 128 * 1024;
        let prefix_len = part_len / 2;
        let payload = "p".repeat(part_len) + &"s".repeat(part_len);
        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                part_bytes: part_len as u64,
                max_in_flight: 2,
            },
        )
        .unwrap();
        // A shifted 206 and a full 200 both decline the probe.
        for probe_start in [Some(part_len), Some(0), None] {
            let accepted = probe_start == Some(part_len);
            let initial = CannedHttpResponse::new("200 OK", &payload)
                .with_header("ETag", "\"v1\"")
                .truncate_body_after(prefix_len);
            let ranged = |start: usize, end: usize| {
                CannedHttpResponse::new("206 Partial Content", &payload[start..=end])
                    .with_header("ETag", "\"v1\"")
                    .with_header(
                        "Content-Range",
                        format!("bytes {start}-{end}/{}", payload.len()),
                    )
            };
            let probe = if let Some(start) = probe_start {
                ranged(start, start + part_len - 1)
            } else {
                // Ignoring Range can also mean omitting the validator on the unused response.
                CannedHttpResponse::new("200 OK", "unused")
            };
            let resume_end = if accepted { part_len } else { payload.len() } - 1;
            let responses = vec![
                Some(initial),
                Some(probe),
                Some(ranged(prefix_len, resume_end)),
            ];
            let origin = ScriptedHttpServer::spawn_sequence(responses);
            let redirect = redirect_to(format!("{}/object", origin.endpoint()));
            assert_eq!(
                body(&transport, &redirect, None).await.unwrap(),
                payload.as_bytes()
            );
            let requests = origin.requests();
            assert_eq!(requests.len(), 3);
            let expected_range = if accepted {
                format!("bytes={prefix_len}-{resume_end}")
            } else {
                format!("bytes={prefix_len}-")
            };
            assert!(request_has_header(&requests[2], "Range", &expected_range));
        }
    }

    #[tokio::test]
    async fn short_chunked_prefix_recovery_retries_only_its_missing_bytes() {
        use futures::TryStreamExt;

        for attempts in [1, 2] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                faults: vec![
                    RangeFault::TruncateAfterFirstByte(1),
                    RangeFault::ShortChunkedPart(2),
                ],
                ..origin_config()
            })
            .await;
            let transport = RedirectTransport::with_parallel_reads(
                None,
                ParallelReadConfig {
                    max_in_flight: 1,
                    ..SETTINGS
                },
            )
            .unwrap();
            let read = follow_read_redirect_streaming_with_transport(
                &transport,
                Url::parse("test://bucket/object").unwrap(),
                &redirect_to(origin.url("object")),
                None,
                Some(&ByteRange {
                    start: 0,
                    end_inclusive: None,
                }),
                &retry::RetryConfig {
                    max_attempts: attempts,
                    ..Default::default()
                },
                None,
            )
            .await
            .unwrap();
            let result = read.stream.try_collect::<Vec<_>>().await;
            let requests = origin.requests();
            assert_eq!(requests[1].range, Some((1, Some(PART - 1))));
            if attempts == 1 {
                assert_eq!(result.unwrap_err().code(), ErrorCode::Transient);
                assert_eq!(requests.len(), 2);
            } else {
                assert_eq!(result.unwrap().concat(), OBJECT);
                assert_eq!(requests[2].range, Some((2, Some(PART - 1))));
                assert_eq!(requests[3].range, Some((PART, Some(2 * PART - 1))));
            }
        }
    }

    #[tokio::test]
    async fn an_initial_chunked_206_that_ends_cleanly_early_resumes_its_missing_bytes() {
        use futures::TryStreamExt;

        let half = OBJECT.len() as u64 / 2;
        for (config, resumed) in [
            // One stream resumes the open-ended remainder.
            (ParallelReadConfig::DISABLED, (half, None)),
            // A split read recovers its prefix up to the 30-byte part boundary.
            (
                ParallelReadConfig {
                    part_bytes: 30,
                    max_in_flight: 1,
                },
                (half, Some(29)),
            ),
            (
                ParallelReadConfig {
                    part_bytes: 30,
                    max_in_flight: 3,
                },
                (half, Some(29)),
            ),
        ] {
            // The caller's open-ended range makes the initial request ranged
            // request 1, answered with a chunked 206 that stops at half.
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                faults: vec![RangeFault::ShortChunkedPart(1)],
                ..origin_config()
            })
            .await;
            let transport = RedirectTransport::with_parallel_reads(None, config).unwrap();
            let read = follow_read_redirect_streaming_with_transport(
                &transport,
                Url::parse("test://bucket/object").unwrap(),
                &redirect_to(origin.url("object")),
                None,
                Some(&ByteRange {
                    start: 0,
                    end_inclusive: None,
                }),
                &retry::RetryConfig::NONE,
                None,
            )
            .await
            .unwrap();
            let bytes = read.stream.try_collect::<Vec<_>>().await;
            assert_eq!(bytes.unwrap().concat(), OBJECT, "{config:?}");
            let requests = origin.requests();
            assert_eq!(requests[0].range, Some((0, None)));
            assert!(
                requests
                    .iter()
                    .any(|r| r.range == Some(resumed) && r.header("if-match") == Some("\"v1\"")),
                "{config:?}: {requests:?}"
            );
        }
    }

    #[tokio::test]
    async fn recovered_prefix_waits_for_slow_probe_headers_before_fetching_the_suffix() {
        use futures::TryStreamExt;
        use ovstorage_plugin_test::{Responder, ResponseGate, Route, ScriptedResponse};

        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                part_bytes: 4,
                max_in_flight: 1,
            },
        )
        .unwrap();
        let partial = |range: &str, body: &[u8]| ScriptedResponse {
            status: 206,
            headers: vec![
                ("ETag".into(), "\"v1\"".into()),
                ("Content-Range".into(), range.into()),
            ],
            body: body.to_vec(),
        };
        for accepted in [true, false] {
            let initial = ScriptedResponse {
                headers: vec![
                    ("ETag".into(), "\"v1\"".into()),
                    ("Content-Length".into(), "12".into()),
                ],
                ..ScriptedResponse::ok(b"a")
            };
            let origin = Responder::start(vec![Route::sequence(
                "GET",
                "/object",
                vec![initial, partial("bytes 1-3/12", b"bcd")],
            )])
            .unwrap();
            let redirect = redirect_to(format!("{}object", origin.base_url()));
            let mut stream = open(&transport, &redirect, None).await;
            assert_eq!(stream.try_next().await.unwrap().unwrap().as_ref(), b"a");
            assert_eq!(stream.try_next().await.unwrap().unwrap().as_ref(), b"bcd");
            let requests = origin.captures();
            assert_eq!(requests.len(), 2);
            assert_eq!(requests[1].header("range"), Some("bytes=1-3"));

            let gate = ResponseGate::new();
            let probe = if accepted {
                partial("bytes 4-7/12", b"efgh")
            } else {
                ScriptedResponse {
                    status: 416,
                    ..ScriptedResponse::ok(b"")
                }
            };
            origin.set_routes(vec![Route::held("GET", "/object", probe, &gate)]);
            let arrival = gate.clone();
            tokio::task::spawn_blocking(move || arrival.wait_requested())
                .await
                .unwrap();

            // Keep the consumer polling beyond the probe's 200 ms head start.
            let mut suffix = Box::pin(stream.try_collect::<Vec<_>>());
            assert!(
                timeout(Duration::from_millis(400), &mut suffix)
                    .await
                    .is_err()
            );
            let requests = origin.captures();
            assert_eq!(
                requests.len(),
                1,
                "only the deferred probe can own the slot"
            );
            assert_eq!(requests[0].header("range"), Some("bytes=4-7"));

            let (range, response) = if accepted {
                ("bytes=8-11", partial("bytes 8-11/12", b"ijkl"))
            } else {
                ("bytes=4-11", partial("bytes 4-11/12", b"efghijkl"))
            };
            origin.set_routes(vec![Route::new("GET", "/object", response)]);
            // Another read queues before the suffix and must get the only slot first.
            let url = Url::parse(&redirect.request.url).unwrap();
            let mut queued = Box::pin(transport.parallel().acquire_for(&url));
            assert!(futures::poll!(&mut queued).is_pending());
            gate.release();
            let permit = timeout(HANG_GUARD, queued).await.unwrap().unwrap();
            assert!(
                timeout(Duration::from_millis(100), &mut suffix)
                    .await
                    .is_err()
            );
            assert!(origin.captures().is_empty());
            drop(permit);
            assert_eq!(
                timeout(HANG_GUARD, suffix).await.unwrap().unwrap().concat(),
                b"efghijkl"
            );
            let requests = origin.captures();
            assert_eq!(requests.len(), 1);
            assert_eq!(requests[0].header("range"), Some(range));
            assert_eq!(requests[0].header("if-match"), Some("\"v1\""));
        }
    }

    #[tokio::test]
    async fn parked_suffix_after_a_declined_probe_allows_another_read_to_commit() {
        use futures::TryStreamExt;

        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![
                RangeFault::TruncateAfterFirstByte(1),
                RangeFault::Reject416OnPart(3),
                RangeFault::TruncateAfterFirstByte(4),
            ],
            // A second read needs a committed probe to get past its prefix.
            stall_full_body_after: Some(PART as usize),
            ..origin_config()
        })
        .await;
        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                max_in_flight: 1,
                ..SETTINGS
            },
        )
        .unwrap();
        let mut first = follow_read_redirect_streaming_with_transport(
            &transport,
            Url::parse("test://bucket/object").unwrap(),
            &redirect_to(origin.url("first")),
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: None,
            }),
            &retry::RetryConfig {
                max_attempts: 2,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .stream;
        let mut received = Vec::new();
        while received.len() < PART as usize {
            received.extend_from_slice(&first.try_next().await.unwrap().unwrap());
        }
        // Park after a frame from the single-stream continuation, then again
        // after a frame from the retry of its truncated body.
        for path in ["second", "third"] {
            received.extend_from_slice(&first.try_next().await.unwrap().unwrap());
            let pool = transport
                .parallel()
                .semaphore_for(&Url::parse(origin.endpoint()).unwrap());
            assert_eq!(
                pool.available_permits(),
                1,
                "a streamed suffix leaves the slot free"
            );
            let other = redirect_to(origin.url(path));
            assert_eq!(
                timeout(HANG_GUARD, body(&transport, &other, None))
                    .await
                    .expect("a committed read can use the parked caller's origin")
                    .unwrap(),
                OBJECT
            );
            assert!(origin.requests().iter().any(|r| {
                r.target.trim_start_matches('/') == path
                    && r.range == Some((2 * PART, Some(3 * PART - 1)))
            }));
        }
        for frame in first.try_collect::<Vec<_>>().await.unwrap() {
            received.extend_from_slice(&frame);
        }
        assert_eq!(received, OBJECT);
        let end = Some(OBJECT.len() as u64 - 1);
        let ranges: Vec<_> = origin
            .requests()
            .iter()
            .filter(|r| r.target == "/first")
            .map(|r| r.range.unwrap())
            .collect();
        assert_eq!(
            ranges,
            [
                (0, None),
                (1, Some(PART - 1)),
                (PART, Some(2 * PART - 1)),
                (PART, end),
                (PART + 1, end)
            ]
        );
    }

    #[tokio::test]
    async fn recovered_prefix_rejects_a_changed_total_before_delivering_bytes() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![
                RangeFault::TruncateAfterFirstByte(1),
                RangeFault::ChangeTotalOnPart(3),
            ],
            ..origin_config()
        })
        .await;
        let redirect = redirect_to(origin.url("object"));
        let mut stream = follow_read_redirect_streaming_with_transport(
            &direct(),
            Url::parse("test://bucket/object").unwrap(),
            &redirect,
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: None,
            }),
            &retry::RetryConfig::NONE,
            None,
        )
        .await
        .unwrap()
        .stream;
        assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), &OBJECT[..1]);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::ObjectModified
        );
        assert_eq!(origin.requests()[2].range, Some((1, Some(PART - 1))));
    }

    #[tokio::test]
    async fn parked_consumer_of_a_recovered_prefix_releases_the_only_origin_slot() {
        let part_len = 48 * 1024;
        let payload = Arc::new(
            (0..2 * part_len)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>(),
        );
        let truncated_at = 1;
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            object: payload.clone(),
            bytes_per_tick: 2 * 1024,
            faults: vec![
                RangeFault::TruncateAfterFirstByte(1),
                RangeFault::ShortChunkedPart(2),
            ],
            ..origin_config()
        })
        .await;
        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                part_bytes: part_len as u64,
                max_in_flight: 1,
            },
        )
        .unwrap();
        let redirect = redirect_to(origin.url("object"));
        // The open-ended response fails after one byte. The missing prefix
        // arrives in paced fragments across two recovery responses.
        let mut stream = follow_read_redirect_streaming_with_transport(
            &transport,
            Url::parse("test://bucket/object").unwrap(),
            &redirect,
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: None,
            }),
            &retry::RetryConfig {
                max_attempts: 2,
                ..Default::default()
            },
            None,
        )
        .await
        .unwrap()
        .stream;
        let mut received = stream.next().await.unwrap().unwrap().to_vec();
        assert_eq!(received.len(), truncated_at);
        assert_eq!(origin.ranged_request_count(), 1);
        let mut recovered = Box::pin(stream.next());
        timeout(HANG_GUARD, async {
            tokio::select! {
                biased;
                () = async {
                    while origin.ranged_request_count() < 3 {
                        tokio::task::yield_now().await;
                    }
                } => {}
                _ = &mut recovered => panic!("expected a bounded prefix recovery request"),
            }
        })
        .await
        .expect("recovery started");
        assert_eq!(
            origin.requests()[1].range,
            Some((truncated_at as u64, Some(part_len as u64 - 1)))
        );
        let resumed_at = truncated_at + (part_len - truncated_at) / 2;
        assert_eq!(
            origin.requests()[2].range,
            Some((resumed_at as u64, Some(part_len as u64 - 1)))
        );
        let other = redirect_to(origin.url("other"));
        let second = timeout(HANG_GUARD, body(&transport, &other, None))
            .await
            .expect("buffered recovery releases its origin permit while the consumer is parked")
            .unwrap();
        assert_eq!(second, *payload);
        assert!(
            origin
                .requests()
                .iter()
                .any(|r| r.target == "/other" && matches!(r.range, Some((_, Some(_))))),
            "the second read used the only origin slot for a closed range"
        );
        let probe_count = || {
            origin
                .requests()
                .iter()
                .filter(|r| {
                    r.target == "/object"
                        && r.range == Some((part_len as u64, Some(payload.len() as u64 - 1)))
                })
                .count()
        };
        assert_eq!(
            probe_count(),
            0,
            "the prefix still owns the only buffer slot"
        );
        let bytes = recovered.await.unwrap().unwrap().try_into_mut().unwrap();
        assert_eq!(bytes.len(), part_len - truncated_at);
        assert_eq!(
            bytes.capacity(),
            bytes.len(),
            "one exact-size recovery buffer"
        );
        received.extend_from_slice(&bytes);
        assert_eq!(received, payload[..part_len]);
        while let Some(chunk) = stream.next().await {
            received.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(received, *payload);
        assert_eq!(probe_count(), 1, "the suffix is fetched only once");
    }

    #[tokio::test]
    async fn changed_etag_on_a_later_part_ends_the_read() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::ChangeEtagOnPart(2)],
            ..origin_config()
        })
        .await;
        let redirect = redirect_to(origin.url("object"));
        let error = body(&direct(), &redirect, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObjectModified);
    }

    #[tokio::test]
    async fn a_declared_etag_does_not_override_vary_range() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        for truncated in [false, true] {
            let mut initial =
                CannedHttpResponse::new("200 OK", "preforig").with_header("Vary", "Range");
            if truncated {
                initial = initial.truncate_body_after(4);
            }
            let alternate = CannedHttpResponse::new("206 Partial Content", "diff")
                .with_header("Content-Range", "bytes 4-7/8");
            let server = ScriptedHttpServer::spawn_sequence(vec![Some(initial), Some(alternate)]);
            let grant = redirect_with_identity(format!("{}/object", server.endpoint()), "object-a");
            let result = body(&direct(), &grant, None).await;
            if truncated {
                assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
            } else {
                assert_eq!(result.unwrap(), b"preforig");
            }
            assert_eq!(server.hits(), 1);
        }
    }

    #[tokio::test]
    async fn range_requests_preserve_the_representation_selected_by_the_initial_get() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        const MODIFIED: &str = "Sun, 06 Nov 1994 08:47:00 GMT";
        for (vary, preset_condition, can_split) in [
            ("Range", false, false),
            ("If-Unmodified-Since", false, false),
            ("If-Unmodified-Since", true, true),
        ] {
            for truncated in [false, true] {
                let mut initial = CannedHttpResponse::new("200 OK", "aaaaaaaaaaaa")
                    .with_header("Vary", vary)
                    .with_header("Date", "Sun, 06 Nov 1994 08:49:00 GMT")
                    .with_header("Last-Modified", MODIFIED);
                if truncated {
                    initial = initial.truncate_body_after(4);
                }
                // Requests selecting another representation yield different bytes
                // at the same length and date as the original response.
                let part = |range| {
                    CannedHttpResponse::new(
                        "206 Partial Content",
                        if can_split { "aaaa" } else { "bbbb" },
                    )
                    .with_header("Content-Range", range)
                    .with_header("Last-Modified", MODIFIED)
                };
                let server = ScriptedHttpServer::spawn_sequence(vec![
                    Some(initial),
                    Some(part("bytes 4-7/12")),
                    Some(part("bytes 8-11/12")),
                ]);
                let mut grant = redirect_to(format!("{}/object", server.endpoint()));
                if preset_condition {
                    grant
                        .request
                        .headers
                        .push(("If-Unmodified-Since".into(), MODIFIED.into()));
                }
                let result = body(&direct(), &grant, None).await;
                if truncated && !can_split {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
                } else {
                    assert_eq!(result.unwrap(), b"aaaaaaaaaaaa");
                }
                assert_eq!(server.hits(), if can_split { 3 } else { 1 }, "Vary: {vary}");
            }
        }
    }

    #[tokio::test]
    async fn a_renewed_grant_must_select_the_original_representation() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        const MODIFIED: &str = "Sun, 06 Nov 1994 08:47:00 GMT";
        let part = |body, content_range| {
            CannedHttpResponse::new("206 Partial Content", body)
                .with_header("Content-Range", content_range)
                .with_header("Last-Modified", MODIFIED)
        };
        let generic = (None, None);
        let declared = (Some("object-a"), None);
        let azure = (None, Some("x-ms-version-id"));
        for split in [false, true] {
            for (header, vary, initial, renewed, (declared_etag, version_header), allowed) in [
                (
                    "Accept-Language",
                    Some("Accept-Language"),
                    "en",
                    "fr",
                    generic,
                    false,
                ),
                ("Accept-Language", None, "en", "fr", generic, false),
                (
                    "Accept-Language",
                    Some("Accept-Language"),
                    "en",
                    "en",
                    generic,
                    true,
                ),
                ("Accept-Language", Some("*"), "en", "en", generic, false),
                ("Accept-Language", Some("*"), "en", "fr", declared, false),
                (
                    "Accept-Language",
                    Some("Accept-Language"),
                    "en",
                    "fr",
                    declared,
                    true,
                ),
                ("Authorization", None, "Bearer a", "Bearer a", generic, true),
                (
                    "Authorization",
                    None,
                    "Bearer a",
                    "Bearer b",
                    generic,
                    false,
                ),
                ("Authorization", None, "Bearer a", "Bearer b", azure, false),
                (
                    "Authorization",
                    None,
                    "Bearer a",
                    "Bearer b",
                    declared,
                    true,
                ),
                (
                    "Authorization",
                    None,
                    "Bearer a",
                    "Basic Yg==",
                    generic,
                    false,
                ),
                ("X-Download-Grant", None, "a", "b", generic, false),
            ] {
                let mut first = CannedHttpResponse::new("200 OK", "aaaaaaaaaaaa")
                    .with_header("Cache-Control", "private")
                    .with_header("Last-Modified", MODIFIED)
                    .with_header("Date", "Sun, 06 Nov 1994 08:49:00 GMT")
                    .truncate_body_after(4);
                if let Some(vary) = vary {
                    first = first.with_header("Vary", vary);
                }
                let mut replies = vec![Some(first)];
                if split {
                    replies.push(Some(part("aaaa", "bytes 4-7/12")));
                }
                replies.push(Some(CannedHttpResponse::new("403 Forbidden", "")));
                let tail = match (split, allowed) {
                    (true, true) => part("aaaa", "bytes 8-11/12"),
                    (true, false) => part("bbbb", "bytes 8-11/12"),
                    (false, true) => part("aaaaaaaa", "bytes 4-11/12"),
                    (false, false) => part("bbbbbbbb", "bytes 4-11/12"),
                };
                replies.push(Some(tail));
                let server = ScriptedHttpServer::spawn_sequence(replies);
                let grant = |value: &str| {
                    let url = format!("{}/object", server.endpoint());
                    let mut redirect = if let Some(etag) = declared_etag {
                        redirect_with_identity(url, etag)
                    } else {
                        redirect_to(url)
                    };
                    redirect.response_parsing.version_header = version_header.map(str::to_owned);
                    if header == "Authorization" {
                        redirect.scope.credential = RedirectCredential::Connection;
                    }
                    redirect.request.headers.push((header.into(), value.into()));
                    redirect
                };
                let config = if split {
                    ParallelReadConfig {
                        max_in_flight: 1,
                        ..SETTINGS
                    }
                } else {
                    ParallelReadConfig::DISABLED
                };
                let transport = RedirectTransport::with_parallel_reads(None, config).unwrap();
                let result = body(&transport, &grant(initial), Some(mint(grant(renewed)))).await;
                if allowed {
                    assert_eq!(result.unwrap(), b"aaaaaaaaaaaa");
                } else {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
                }
                let requests = server.requests();
                if vary == Some("*") {
                    // A wildcard cannot authorize the first Range after truncation.
                    assert_eq!(requests.len(), 1);
                    continue;
                }
                assert_eq!(
                    requests.len(),
                    2 + usize::from(split) + usize::from(allowed)
                );
                let rejected = &requests[1 + usize::from(split)];
                assert!(request_has_header(rejected, header, initial));
                if declared_etag.is_none() {
                    assert!(request_has_header(
                        rejected,
                        "If-Unmodified-Since",
                        MODIFIED
                    ));
                }
                if allowed {
                    assert!(request_has_header(
                        requests.last().unwrap(),
                        header,
                        renewed
                    ));
                }
            }
        }
    }

    #[tokio::test]
    async fn azure_bearer_renewal_keeps_the_original_blob_and_representation() {
        use futures::TryStreamExt;
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};

        let connection = RedirectCredential::Connection;
        let managed = ("account.blob.core.windows.net", false);
        let custom = "blob.example.test";
        let azure = Some("x-ms-version-id");
        let tag = ("ETag".into(), "\"v1\"".into());
        let part = |body: &[u8], span: &str| ScriptedResponse {
            status: 206,
            headers: vec![tag.clone(), ("Content-Range".into(), span.into())],
            body: body.to_vec(),
        };
        for split in [false, true] {
            for ((host, declared), vary, renewed_scope, first_header, renewed_header, allowed) in [
                (managed, None, connection, azure, azure, true),
                (
                    managed,
                    Some("Authorization"),
                    connection,
                    azure,
                    azure,
                    false,
                ),
                (
                    managed,
                    None,
                    RedirectCredential::Unspecified,
                    azure,
                    azure,
                    false,
                ),
                (managed, None, connection, azure, None, false),
                (managed, None, connection, None, azure, false),
                ((custom, false), None, connection, azure, azure, false),
                ((custom, true), None, connection, azure, azure, true),
            ] {
                // Only the first four bytes arrive from the original request.
                let mut first = part(b"aaaa", "bytes 0-15/16");
                first.headers.push(("Content-Length".into(), "16".into()));
                if let Some(vary) = vary {
                    first.headers.push(("Vary".into(), vary.into()));
                }
                let mut replies = vec![first];
                if split {
                    replies.push(part(b"aaaa", "bytes 4-7/16"));
                }
                replies.push(ScriptedResponse {
                    status: 403,
                    ..ScriptedResponse::ok(b"")
                });

                // Separate namespaces can assign the same ETag to different bytes.
                let suffix = if allowed {
                    b"aaaaaaaaaaaa"
                } else {
                    b"bbbbbbbbbbbb"
                };
                let (range, replacement) = if split {
                    (
                        "bytes=8-11",
                        vec![
                            part(&suffix[..4], "bytes 8-11/16"),
                            part(&suffix[4..8], "bytes 12-15/16"),
                        ],
                    )
                } else {
                    ("bytes=4-", vec![part(suffix, "bytes 4-15/16")])
                };
                let path = "/container/blob";
                let origin = Responder::start(vec![
                    Route::sequence("GET", path, replies)
                        .requiring_header("Authorization", "Bearer original"),
                    Route::sequence("GET", path, replacement)
                        .requiring_header("Authorization", "Bearer renewed"),
                ])
                .unwrap();
                let grant = |bearer: &str, credential, version_header: Option<&str>| {
                    let url = format!("https://{host}{path}");
                    let mut grant = if declared {
                        redirect_with_identity(url, "shared-blob")
                    } else {
                        redirect_to(url)
                    };
                    grant.scope.credential = credential;
                    grant.request.headers = vec![
                        ("Authorization".into(), format!("Bearer {bearer}")),
                        ("x-ms-version".into(), "2023-11-03".into()),
                    ];
                    grant.response_parsing.etag_header = Some("etag".into());
                    grant.response_parsing.version_header = version_header.map(str::to_owned);
                    grant
                };
                let config = if split {
                    ParallelReadConfig {
                        max_in_flight: 1,
                        ..SETTINGS
                    }
                } else {
                    ParallelReadConfig::DISABLED
                };
                let (_tls, transport) = tls_transport_for_origin(host, &origin.base_url(), config);
                let read = follow_read_redirect_streaming_with_transport(
                    &transport,
                    Url::parse("azure://account/container/blob").unwrap(),
                    &grant("original", connection, first_header),
                    None,
                    Some(&ByteRange {
                        start: 0,
                        end_inclusive: None,
                    }),
                    &retry::RetryConfig::NONE,
                    Some(mint(grant("renewed", renewed_scope, renewed_header))),
                )
                .await
                .unwrap();
                let result = read.stream.try_collect::<Vec<_>>().await;
                let requests = origin.captures();
                let rejected = 1 + usize::from(split);
                assert_eq!(requests[rejected].header("range"), Some(range));
                assert_eq!(
                    requests[rejected].header("authorization"),
                    Some("Bearer original")
                );
                if allowed {
                    assert_eq!(result.unwrap().concat(), b"aaaaaaaaaaaaaaaa");
                    let retried = &requests[rejected + 1..];
                    assert_eq!(retried[0].header("range"), Some(range));
                    assert_eq!(retried.len(), 1 + usize::from(split));
                    assert!(retried.iter().all(|request| {
                        request.header("authorization") == Some("Bearer renewed")
                            && request.header("if-match") == Some("\"v1\"")
                            && request.header("x-ms-version") == Some("2023-11-03")
                    }));
                } else {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
                    assert_eq!(requests.len(), rejected + 1);
                }
            }
        }
    }

    #[test]
    fn representation_headers_preserve_absent_and_repeated_vary_fields() {
        use reqwest::header::{HeaderMap, HeaderValue, VARY};
        let mut response = HeaderMap::new();
        response.append(VARY, HeaderValue::from_static("x-absent, X-Flavor"));
        response.append(VARY, HeaderValue::from_static("Range"));
        let mut original = HeaderMap::new();
        original.append("x-flavor", HeaderValue::from_static("a"));
        original.append("x-flavor", HeaderValue::from_static("b"));
        let evidence = RepresentationHeaders::capture(0, &original, &response, false);
        let mut changed = original.clone();
        changed.insert("accept", HeaderValue::from_static("*/*"));
        assert!(evidence.matches(&changed, false, None, false));
        assert!(!evidence.matches(&changed, true, None, false));
        changed.insert("range", HeaderValue::from_static("bytes=4-7"));
        assert!(!evidence.matches(&changed, false, None, false));
        changed.remove("range");
        changed.insert("x-absent", HeaderValue::from_static(""));
        assert!(!evidence.matches(&changed, false, None, false));
        changed.remove("x-absent");
        changed.insert("x-flavor", HeaderValue::from_static("a"));
        assert!(!evidence.matches(&changed, false, None, false));
        response.append(VARY, HeaderValue::from_static("invalid field name"));
        let unknown = RepresentationHeaders::capture(0, &original, &response, false);
        assert!(!unknown.matches(&original, false, None, false));
    }

    #[test]
    fn renewal_compares_added_and_removed_grant_headers_without_vary() {
        use reqwest::header::{AUTHORIZATION, IF_MATCH, IF_UNMODIFIED_SINCE};
        let mut original = HeaderMap::new();
        original.insert(AUTHORIZATION, HeaderValue::from_static("Bearer old"));
        original.append("x-grant", HeaderValue::from_static("first"));
        original.append("x-grant", HeaderValue::from_static("second"));
        let evidence = RepresentationHeaders::capture(0, &original, &HeaderMap::new(), false);
        let mut part = original.clone();
        part.insert("range", HeaderValue::from_static("bytes=4-7"));
        part.insert(IF_MATCH, HeaderValue::from_static("\"v1\""));
        assert!(evidence.matches(&part, false, Some(&IF_MATCH), false));
        assert!(!evidence.matches(&part, false, Some(&IF_UNMODIFIED_SINCE), false));
        part.append(AUTHORIZATION, HeaderValue::from_static("Bearer fresh"));
        assert!(!evidence.matches(&part, false, Some(&IF_MATCH), true));
        part.insert(AUTHORIZATION, HeaderValue::from_static("Bearer fresh"));
        assert!(!evidence.matches(&part, false, Some(&IF_MATCH), false));
        assert!(evidence.matches(&part, false, Some(&IF_MATCH), true));
        part.insert("cookie", HeaderValue::from_static("object=b"));
        assert!(!evidence.matches(&part, false, Some(&IF_MATCH), true));
        part.remove("cookie");
        part.remove("x-grant");
        assert!(!evidence.matches(&part, false, Some(&IF_MATCH), true));
        part.append("x-grant", HeaderValue::from_static("second"));
        part.append("x-grant", HeaderValue::from_static("first"));
        assert!(!evidence.matches(&part, false, Some(&IF_MATCH), true));
    }

    #[test]
    fn vary_capture_bounds_distinct_field_names_across_header_lines() {
        use reqwest::header::VARY;
        let request = HeaderMap::new();
        let mut response = HeaderMap::new();
        let names: Vec<_> = (0..64).map(|i| format!("x-selector-{i}")).collect();
        response.append(VARY, HeaderValue::from_str(&names.join(",")).unwrap());
        response.append(VARY, HeaderValue::from_static("X-Selector-0, x-selector-0"));
        let at_limit = RepresentationHeaders::capture(0, &request, &response, false);
        assert!(at_limit.matches(&request, false, None, false));
        response.append(VARY, HeaderValue::from_static("one-more"));
        let over_limit = RepresentationHeaders::capture(0, &request, &response, false);
        assert!(!over_limit.allows_parts(None));
        assert!(!over_limit.matches(&request, false, None, false));
    }

    #[tokio::test]
    async fn weak_and_unspecified_custom_validators_cannot_pin_parts() {
        for strength in [EtagStrength::Weak, EtagStrength::Unspecified] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                etag: None,
                extra_headers: vec![("x-version".into(), "unchanged".into())],
                faults: vec![RangeFault::CorruptPart(1)],
                ..origin_config()
            })
            .await;
            let mut redirect = redirect_to(origin.url("object"));
            redirect.response_parsing.etag_header = Some("x-version".into());
            redirect.response_parsing.etag_strength = strength;
            assert_eq!(body(&direct(), &redirect, None).await.unwrap(), OBJECT);
            assert_eq!(origin.requests().len(), 1);
        }
    }

    #[tokio::test]
    async fn wire_etag_pins_parts_when_the_custom_validator_is_weak() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            extra_headers: vec![("x-version".into(), "unchanged".into())],
            faults: vec![RangeFault::ChangeEtagOnPart(1)],
            ..origin_config()
        })
        .await;
        let mut redirect = redirect_to(origin.url("object"));
        redirect.response_parsing.etag_header = Some("x-version".into());
        redirect.response_parsing.etag_strength = EtagStrength::Weak;
        let error = body(&direct(), &redirect, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObjectModified);
    }

    #[tokio::test]
    async fn parts_must_repeat_the_configured_header_alongside_the_wire_etag() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        let initial = CannedHttpResponse::new("200 OK", "abcdefgh")
            .with_header("ETag", "\"v1\"")
            .with_header("x-version", "before");
        let part = CannedHttpResponse::new("206 Partial Content", "efgh")
            .with_header("ETag", "\"v1\"")
            .with_header("Content-Range", "bytes 4-7/8")
            .with_header("x-version", "after");
        let origin = ScriptedHttpServer::spawn_sequence(vec![Some(initial), Some(part)]);
        let mut redirect = redirect_to(format!("{}/object", origin.endpoint()));
        redirect.response_parsing.etag_header = Some("x-version".into());
        redirect.response_parsing.etag_strength = EtagStrength::Unspecified;
        let error = body(&direct(), &redirect, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObjectModified);
        let requests = origin.requests();
        assert_eq!(requests.len(), 2);
        assert!(request_has_header(&requests[1], "If-Match", "\"v1\""));
    }

    #[tokio::test]
    async fn part_precondition_rejected_by_updated_origin_is_object_modified() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(1)],
            ..origin_config()
        })
        .await;
        let updated = RangeOrigin::spawn(RangeOriginConfig {
            etag: Some("v2".into()),
            ..origin_config()
        })
        .await;
        let original = redirect_with_identity(origin.url("object"), "object-a");
        let fresh = redirect_with_identity(updated.url("object"), "object-a");
        let error = body(&direct(), &original, Some(mint(fresh)))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObjectModified);
        let requests = updated.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].range, Some((PART, Some(2 * PART - 1))));
        assert_eq!(requests[0].header("if-match"), Some("\"v1\""));
    }

    #[tokio::test]
    async fn wire_etag_cannot_pin_a_different_resource_after_remint() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(2)],
            ..origin_config()
        })
        .await;
        let replacement = RangeOrigin::spawn(RangeOriginConfig {
            object: Arc::new(vec![b'x'; OBJECT.len()]),
            ..origin_config()
        })
        .await;
        let original = redirect_to(origin.url("object"));
        let fresh = redirect_to(replacement.url("object"));
        let error = body(&direct(), &original, Some(mint(fresh)))
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ObjectModified);
        assert!(replacement.requests().is_empty());
    }

    fn forwarded(url: String) -> ReadRedirect {
        let mut redirect = redirect_to(url);
        redirect.scope.credential = RedirectCredential::Unspecified;
        redirect
    }

    /// After the probe, a renewed grant that names a new URL without a
    /// declared strong identity fails the read before anything is sent to it.
    /// The replacement serves different bytes under the same strong `ETag`,
    /// which `If-Match` would accept, so the wire ETag cannot tie the URLs.
    #[tokio::test]
    async fn a_renewal_to_a_new_url_cannot_splice_a_committed_read() {
        for credential in [
            RedirectCredential::Unspecified,
            RedirectCredential::Connection,
        ] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                faults: vec![RangeFault::Forbid403OnPart(2)],
                ..origin_config()
            })
            .await;
            let replacement = RangeOrigin::spawn(RangeOriginConfig {
                object: Arc::new(vec![b'!'; OBJECT.len()]),
                ..origin_config()
            })
            .await;
            let mut fresh = redirect_to(replacement.url("object"));
            fresh.scope.credential = credential;
            let error = body(
                &direct(),
                &forwarded(origin.url("object")),
                Some(mint(fresh)),
            )
            .await
            .unwrap_err();
            assert_eq!(error.code(), ErrorCode::ObjectModified, "{credential:?}");
            assert!(replacement.requests().is_empty(), "{credential:?}");
        }
    }

    /// Before range support is proven, the original response is still one
    /// consistent read. A renewed grant that cannot be tied to the original
    /// object leaves the read to it instead of failing.
    #[tokio::test]
    async fn an_unproven_renewal_during_discovery_finishes_on_the_original_response() {
        // A strong Last-Modified guards parts, but cannot tie a new URL to the object.
        let config = || RangeOriginConfig {
            etag: None,
            last_modified: Some((
                "Sun, 06 Nov 1994 08:47:00 GMT".into(),
                "Sun, 06 Nov 1994 08:49:00 GMT".into(),
            )),
            ..origin_config()
        };
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(1)],
            ..config()
        })
        .await;
        let replacement = RangeOrigin::spawn(config()).await;
        let original = forwarded(origin.url("object"));
        let fresh = forwarded(replacement.url("object"));
        assert_eq!(
            body(&direct(), &original, Some(mint(fresh))).await.unwrap(),
            OBJECT
        );
        assert_eq!(origin.ranged_request_count(), 1);
        assert!(replacement.requests().is_empty());
    }

    /// Grants that live 60 ms against a read that takes many of them, with a
    /// 403 from the origin on two parts several grants apart. Each grant
    /// renewed for its age may re-mint after a 403 once, so neither refusal
    /// ends the read.
    #[tokio::test]
    async fn a_split_read_outliving_many_grants_re_mints_each_refusal() {
        use std::sync::atomic::AtomicUsize;

        const LIFETIME: Duration = Duration::from_millis(60);
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            // The second refusal reaches a part sent long after the first
            // re-mint, under a grant renewed for its age since.
            faults: vec![
                RangeFault::Forbid403OnPart(2),
                RangeFault::Forbid403OnPart(8),
            ],
            ..origin_config()
        })
        .await;
        let url = origin.url("object");
        let grant = move || {
            let mut redirect = redirect_to(url.clone());
            redirect.expires_at = SystemTime::now() + LIFETIME;
            redirect.scope.expires_at = redirect.expires_at;
            redirect
        };
        let mints = Arc::new(AtomicUsize::new(0));
        let renew: RedirectMint = {
            let grant = grant.clone();
            let mints = mints.clone();
            Arc::new(move || {
                mints.fetch_add(1, Ordering::Relaxed);
                let fresh = grant();
                Box::pin(async move { Ok(fresh) })
            })
        };
        let mut stream = open(&direct(), &grant(), Some(renew)).await;
        let mut bytes = Vec::new();
        while let Some(frame) = timeout(HANG_GUARD, stream.next())
            .await
            .expect("the read keeps making progress")
        {
            bytes.extend_from_slice(&frame.expect("no refusal ends the read"));
            sleep(Duration::from_millis(80)).await;
        }
        assert_eq!(bytes, OBJECT);
        assert!(mints.load(Ordering::Relaxed) >= 4);
        assert_eq!(origin.ranged_request_count(), 11);
    }

    /// A grant is replaced once it nears its expiry, while it is still valid.
    /// A renewal that fails then keeps the valid grant until it expires.
    #[tokio::test]
    async fn a_grant_is_renewed_ahead_of_its_expiry() {
        use std::sync::atomic::AtomicUsize;

        const ORIGINAL: &str = "https://cdn.example/object";
        let lifetime = Duration::from_millis(600);
        let grant = || {
            let mut grant = redirect_to(ORIGINAL.into());
            grant.expires_at = SystemTime::now() + lifetime;
            grant.scope.expires_at = grant.expires_at;
            grant
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let counting = |result: fn() -> Result<ReadRedirect>| -> RedirectMint {
            let calls = calls.clone();
            Arc::new(move || {
                calls.fetch_add(1, Ordering::Relaxed);
                Box::pin(async move { result() })
            })
        };
        let renewed = counting(|| Ok(redirect_to("https://cdn.example/renewed".into())));
        let refused = counting(|| Err(Error::new(ErrorCode::Transient, "producer unavailable")));

        let state = LiveRedirect::new(grant());
        let early = state.snapshot(Some(&renewed)).await.unwrap();
        assert_eq!((early.generation, calls.load(Ordering::Relaxed)), (0, 0));
        // Past the renewal point (half of a short lifetime), well before expiry.
        sleep(lifetime * 7 / 12).await;
        let due = state.snapshot(Some(&renewed)).await.unwrap();
        assert_eq!(due.generation, 1);
        assert_eq!(due.redirect.request.url, "https://cdn.example/renewed");
        assert_eq!(calls.load(Ordering::Relaxed), 1);

        calls.store(0, Ordering::Relaxed);
        let state = LiveRedirect::new(grant());
        sleep(lifetime * 7 / 12).await;
        let kept = state.snapshot(Some(&refused)).await.unwrap();
        assert_eq!(kept.redirect.request.url, ORIGINAL);
        let again = state.snapshot(Some(&refused)).await.unwrap();
        assert_eq!(again.redirect.request.url, ORIGINAL);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        // Without a producer to ask, a valid grant is used as it is.
        let state = LiveRedirect::new(grant());
        sleep(lifetime * 7 / 12).await;
        assert_eq!(state.snapshot(None).await.unwrap().generation, 0);
    }

    /// A resumed range for an object of another length is refused, even under
    /// a validator that no response repeats.
    #[tokio::test]
    async fn an_unsplit_resume_must_report_the_original_object_length() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        let first = CannedHttpResponse::new("206 Partial Content", "aaaaaaaaaaaa")
            .with_header("Content-Range", "bytes 0-11/12")
            .truncate_body_after(4);
        let longer = CannedHttpResponse::new("206 Partial Content", "bbbbbbbb")
            .with_header("Content-Range", "bytes 4-11/20");
        let origin = ScriptedHttpServer::spawn_sequence(vec![Some(first), Some(longer)]);
        let redirect = redirect_with_identity(format!("{}/object", origin.endpoint()), "object-a");
        let transport =
            RedirectTransport::with_parallel_reads(None, ParallelReadConfig::DISABLED).unwrap();
        let mut stream = follow_read_redirect_streaming_with_transport(
            &transport,
            Url::parse("test://bucket/object").unwrap(),
            &redirect,
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: Some(11),
            }),
            &retry::RetryConfig::default(),
            None,
        )
        .await
        .unwrap()
        .stream;
        let mut delivered = Vec::new();
        let error = loop {
            match stream.next().await.expect("the read must not end cleanly") {
                Ok(frame) => delivered.extend_from_slice(&frame),
                Err(error) => break error,
            }
        };
        assert_eq!(delivered, b"aaaa");
        assert_eq!(error.code(), ErrorCode::ObjectModified, "{error}");
        assert_eq!(origin.requests().len(), 2);
    }

    #[test]
    fn signature_rotation_requires_two_request_scoped_grants_of_the_same_format() {
        let grant = |query, credential| {
            let mut redirect =
                redirect_to(format!("https://account.blob.core.windows.net/key?{query}"));
            redirect.scope.credential = credential;
            redirect
        };
        let old = "sv=2023-11-03&sr=b&sig=old&versionid=v";
        let new = "sv=2023-11-03&sr=b&sig=new&versionid=v";
        let request = RedirectCredential::Request;
        let public = RedirectCredential::None;
        for (a, b, matches) in [
            (request, request, true),
            (public, request, false),
            (request, public, false),
        ] {
            let original = RedirectResource::new(&grant(old, a));
            let fresh = grant(new, b);
            assert_eq!(
                original.matches(&redirect_resource_url(&fresh), &fresh),
                matches
            );
        }
        let original = RedirectResource::new(&grant(old, request));
        let unsigned = grant("sr=b&versionid=v", request);
        assert!(!original.matches(&redirect_resource_url(&unsigned), &unsigned));
    }

    fn tls_transport_for_origin(
        host: &str,
        origin: &str,
        config: ParallelReadConfig,
    ) -> (ovstorage_plugin_test::TlsTestServer, RedirectTransport) {
        use ovstorage_plugin_test::{TlsTestServer, certificate_pem_file};

        let local_address =
            |endpoint: &str| Url::parse(endpoint).unwrap().socket_addrs(|| None).unwrap()[0];
        let tls = TlsTestServer::relay_to(local_address(origin));
        let mut transport = RedirectTransport::with_parallel_reads(None, config).unwrap();
        // Keep the logical HTTPS authority but trust only the local fixture certificate.
        let cert = std::fs::read(certificate_pem_file().path()).unwrap();
        transport.direct = reqwest::Client::builder()
            .no_proxy()
            .http1_only()
            .redirect(reqwest::redirect::Policy::none())
            .tls_built_in_root_certs(false)
            .add_root_certificate(reqwest::Certificate::from_pem(&cert).unwrap())
            .danger_accept_invalid_hostnames(true)
            .resolve(host, local_address(tls.endpoint()))
            .build()
            .unwrap();
        (tls, transport)
    }

    #[tokio::test]
    async fn unsplit_resume_refuses_a_query_selected_object_with_the_same_wire_etag() {
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};

        let tag = ("ETag".into(), "\"v1\"".into());
        let initial = ScriptedResponse {
            status: 200,
            headers: vec![tag.clone(), ("Content-Length".into(), "4".into())],
            body: b"aa".to_vec(),
        };
        let forbidden = ScriptedResponse {
            status: 403,
            ..ScriptedResponse::ok(b"")
        };
        // This other object has its own "v1" and a valid but different suffix.
        let replacement = ScriptedResponse {
            status: 206,
            headers: vec![tag, ("Content-Range".into(), "bytes 2-3/4".into())],
            body: b"bb".to_vec(),
        };
        // This service uses its SAS-shaped query to choose the object.
        const FIRST: &str = "/object?sv=2023-11-03&sr=b&sp=r&se=2026-01-02&sig=A";
        const SECOND: &str = "/object?sv=2023-11-03&sr=b&sp=r&se=2026-01-02&sig=B";
        let origin = Responder::start(vec![
            Route::sequence("GET", FIRST, vec![initial, forbidden]),
            Route::new("GET", SECOND, replacement),
        ])
        .unwrap();
        let host = "downloads.example.org";
        let (_tls, transport) =
            tls_transport_for_origin(host, &origin.base_url(), ParallelReadConfig::DISABLED);
        let grant = |path: &str| {
            let mut redirect = redirect_to(format!("https://{host}{path}"));
            redirect.scope.credential = RedirectCredential::Request;
            redirect
        };
        let mut stream = open(&transport, &grant(FIRST), Some(mint(grant(SECOND)))).await;
        assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), b"aa");
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::ObjectModified
        );
        let requests = origin.captures();
        assert_eq!(requests.len(), 2);
        assert!(requests.iter().all(|r| r.path == FIRST));
        assert_eq!(requests[1].header("range"), Some("bytes=2-"));
        assert_eq!(requests[1].header("if-match"), Some("\"v1\""));
    }

    #[tokio::test]
    async fn custom_s3_renewal_with_a_different_signer_rejects_a_matching_timestamp() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_has_header};

        const MODIFIED: &str = "Sun, 06 Nov 1994 08:47:00 GMT";
        let range = |bytes, span| {
            CannedHttpResponse::new("206 Partial Content", bytes)
                .with_header("Content-Range", span)
                .with_header("Last-Modified", MODIFIED)
        };
        for config in [
            ParallelReadConfig::DISABLED,
            ParallelReadConfig {
                max_in_flight: 1,
                ..SETTINGS
            },
        ] {
            let first = CannedHttpResponse::new("200 OK", "aaaaaaaaaaaa")
                .with_header("Last-Modified", MODIFIED)
                .with_header("Date", "Sun, 06 Nov 1994 08:49:00 GMT")
                .truncate_body_after(4);
            let mut replies = vec![Some(first)];
            let other_account = if config.enabled() {
                replies.push(Some(range("aaaa", "bytes 4-7/12")));
                range("bbbb", "bytes 8-11/12")
            } else {
                range("bbbbbbbb", "bytes 4-11/12")
            };
            replies.extend([
                Some(CannedHttpResponse::new("403 Forbidden", "")),
                Some(other_account),
            ]);
            let origin = ScriptedHttpServer::spawn_sequence(replies);
            let grant = |key, signature| {
                let mut redirect = redirect_to(format!(
                    "{}/bucket/object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host\
                     &X-Amz-Credential={key}%2F20260101%2Fus-east-1%2Fs3%2Faws4_request\
                     &X-Amz-Date=20260101T000000Z&X-Amz-Expires=300&X-Amz-Signature={signature}",
                    origin.endpoint()
                ));
                redirect.scope.credential = RedirectCredential::Request;
                redirect.response_parsing.version_header = Some("x-amz-version-id".into());
                redirect
            };
            let transport = RedirectTransport::with_parallel_reads(None, config).unwrap();
            let result = body(
                &transport,
                &grant("first", "old"),
                Some(mint(grant("second", "new"))),
            )
            .await;
            assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
            let requests = origin.requests();
            assert_eq!(requests.len(), 2 + usize::from(config.enabled()));
            assert!(
                requests
                    .iter()
                    .all(|req| req.contains("X-Amz-Credential=first%2F"))
            );
            assert!(request_has_header(
                requests.last().unwrap(),
                "If-Unmodified-Since",
                MODIFIED
            ));
        }
    }

    #[tokio::test]
    async fn custom_s3_sigv4_renewal_guards_parts_and_resume() {
        assert_custom_presign_renewal("x-amz-version-id", |token, version| {
            format!(
                "bucket/object?versionId={version}&X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host\
                 &X-Amz-Credential=key%2F20260101%2Fus-east-1%2Fs3%2Faws4_request\
                 &X-Amz-Date=20260101T000000Z&X-Amz-Expires=60&X-Amz-Signature={token}"
            )
        })
        .await;
    }

    #[tokio::test]
    async fn custom_azure_sas_renewal_guards_parts_and_resume() {
        assert_custom_presign_renewal("x-ms-version-id", |token, version| {
            let day = if token == "old" { "01" } else { "02" };
            format!(
                "account/container/object?versionid={version}&sv=2021-12-02&sr=b\
                 &se=2026-01-{day}T00%3A05%3A00Z&sp=r&spr=https%2Chttp&sig={token}"
            )
        })
        .await;
    }

    #[tokio::test]
    async fn custom_gcs_signed_url_renewal_guards_parts_and_resume() {
        assert_custom_presign_renewal("x-goog-generation", |token, version| {
            let day = if token == "old" { "20260101" } else { "20260102" };
            format!(
                "bucket/object?generation={version}&X-Goog-Algorithm=GOOG4-RSA-SHA256\
                 &X-Goog-Credential=reader%40example.test%2F{day}%2Fauto%2Fstorage%2Fgoog4_request\
                 &X-Goog-Date={day}T000000Z&X-Goog-Expires=300&X-Goog-SignedHeaders=host&X-Goog-Signature={token}"
            )
        })
        .await;
    }

    async fn assert_custom_presign_renewal(
        version_header: &str,
        target: impl Fn(&str, &str) -> String,
    ) {
        use futures::TryStreamExt;

        for (config, faults) in [
            (
                ParallelReadConfig::DISABLED,
                vec![RangeFault::TruncatePart(1), RangeFault::Forbid403OnPart(2)],
            ),
            // The open-ended first GET and the probe succeed before a part needs renewal.
            (
                ParallelReadConfig {
                    max_in_flight: 1,
                    ..SETTINGS
                },
                vec![RangeFault::Forbid403OnPart(3)],
            ),
        ] {
            // Both grants must identify the signing protocol or declare a strong identity.
            for (declared, version_headers, fresh_version, accepted) in [
                (false, [true, true], "1", true),
                (false, [true, true], "2", false),
                (false, [true, false], "1", false),
                (false, [false, true], "1", false),
                (false, [false, false], "1", false),
                (true, [false, false], "1", true),
            ] {
                let origin = RangeOrigin::spawn(RangeOriginConfig {
                    faults: faults.clone(),
                    extra_headers: vec![(version_header.into(), "1".into())],
                    ..origin_config()
                })
                .await;
                let grant = |token, version, identifies_protocol| {
                    let url = origin.url(&target(token, version));
                    let mut redirect = if declared {
                        redirect_with_identity(url, "identity")
                    } else {
                        redirect_to(url)
                    };
                    redirect.scope.credential = RedirectCredential::Request;
                    if identifies_protocol {
                        redirect.response_parsing.version_header = Some(version_header.into());
                        if version_header == "x-goog-generation" {
                            redirect.response_parsing.etag_header = Some(version_header.into());
                            redirect.response_parsing.etag_strength = EtagStrength::Strong;
                        }
                    }
                    redirect
                };
                let transport = RedirectTransport::with_parallel_reads(None, config).unwrap();
                let read = follow_read_redirect_streaming_with_transport(
                    &transport,
                    Url::parse("test://bucket/object").unwrap(),
                    &grant("old", "1", version_headers[0]),
                    None,
                    Some(&ByteRange {
                        start: 0,
                        end_inclusive: None,
                    }),
                    &retry::RetryConfig::NONE,
                    Some(mint(grant("new", fresh_version, version_headers[1]))),
                )
                .await
                .unwrap();
                let result = read.stream.try_collect::<Vec<_>>().await;
                let requests = origin.requests();
                let fresh_target = format!("/{}", target("new", fresh_version));
                let replacement = requests.iter().find(|r| r.target == fresh_target);
                if accepted {
                    assert_eq!(result.unwrap().concat(), OBJECT);
                    let retried = replacement.expect("renewed grant used for the rejected range");
                    assert_eq!(retried.header("if-match"), Some("\"v1\""));
                    let rejected = if config.enabled() { 2 } else { 1 };
                    assert_eq!(retried.range, requests[rejected].range);
                } else {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
                    assert!(replacement.is_none());
                }
            }
        }
    }

    async fn assert_presign_renewal(
        host: &str,
        original_path: &str,
        fresh_path: &str,
        same_resource: bool,
    ) {
        use futures::TryStreamExt;

        for (config, faults) in [
            (
                ParallelReadConfig::DISABLED,
                vec![RangeFault::TruncatePart(1), RangeFault::Forbid403OnPart(2)],
            ),
            (
                ParallelReadConfig {
                    max_in_flight: 1,
                    ..SETTINGS
                },
                vec![RangeFault::Forbid403OnPart(3)],
            ),
        ] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                faults,
                ..origin_config()
            })
            .await;
            let (_tls, transport) = tls_transport_for_origin(host, origin.endpoint(), config);
            let base = Url::parse(&format!("https://{host}/")).unwrap();
            let grant = |path| {
                let mut redirect = redirect_to(base.join(path).unwrap().into());
                redirect.scope.credential = RedirectCredential::Request;
                redirect
            };
            let read = follow_read_redirect_streaming_with_transport(
                &transport,
                Url::parse("test://bucket/object").unwrap(),
                &grant(original_path),
                None,
                Some(&ByteRange {
                    start: 0,
                    end_inclusive: None,
                }),
                &retry::RetryConfig::NONE,
                Some(mint(grant(fresh_path))),
            )
            .await
            .unwrap();
            let result = read.stream.try_collect::<Vec<_>>().await;
            let requests = origin.requests();
            let retry_index = if config.enabled() { 3 } else { 2 };
            if same_resource {
                assert_eq!(result.unwrap().concat(), OBJECT);
                let retry = &requests[retry_index];
                assert!(retry.target.contains("Signature=new"));
                assert_eq!(retry.header("if-match"), Some("\"v1\""));
                assert_eq!(retry.range, requests[retry_index - 1].range);
            } else {
                assert_eq!(result.unwrap_err().code(), ErrorCode::ObjectModified);
                assert_eq!(requests.len(), retry_index);
            }
        }
    }

    #[tokio::test]
    async fn resume_and_committed_parts_accept_rotated_s3_session_credentials_for_the_same_version()
    {
        let original = "object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host\
                        &X-Amz-Security-Token=first-token&X-Amz-Credential=first%2F20260101%2Fregion%2Fs3%2Faws4_request\
                        &versionId=1&X-Amz-Date=20260101T235950Z&X-Amz-Expires=60&X-Amz-Signature=old";
        for (principal, version, same_resource) in
            [("first", 1, true), ("first", 2, false), ("second", 1, true)]
        {
            let fresh = format!(
                "dir/../object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-SignedHeaders=host\
                 &X-Amz-Security-Token=next-token&X-Amz-Signature=new\
                 &X-Amz-Credential={principal}%2F20260102%2Fregion%2Fs3%2Faws4_request\
                 &X-Amz-Date=20260102T000020Z&X-Amz-Expires=120&versionId={version}#fragment"
            );
            assert_presign_renewal(
                "bucket.s3.us-east-1.amazonaws.com",
                original,
                &fresh,
                same_resource,
            )
            .await;
        }
    }

    #[tokio::test]
    async fn gcs_presign_renewal_must_keep_the_signing_principal() {
        let original = "object?generation=7&X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-SignedHeaders=host&X-Goog-Expires=60\
                 &X-Goog-Credential=first%40example.test%2F20260101%2Fauto%2Fstorage%2Fgoog4_request\
                        &X-Goog-Date=20260101T235950Z&X-Goog-Signature=old";
        for (principal, same_resource) in [("first", true), ("second", false)] {
            let fresh = format!(
                "object?generation=7&X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-SignedHeaders=host&X-Goog-Expires=60\
                 &X-Goog-Credential={principal}%40example.test%2f20260102%2fauto%2fstorage%2fgoog4_request\
                 &X-Goog-Date=20260102T000020Z&X-Goog-Signature=new"
            );
            assert_presign_renewal("storage.googleapis.com", original, &fresh, same_resource).await;
        }
    }

    #[tokio::test]
    async fn weak_etag_alone_does_not_resume_an_unsplit_stream() {
        use futures::TryStreamExt;

        let origin = RangeOrigin::spawn(RangeOriginConfig {
            etag: Some("W/\"v1\"".into()),
            faults: vec![RangeFault::TruncatePart(1)],
            ..origin_config()
        })
        .await;
        let read = follow_read_redirect_streaming_with_transport(
            &direct(),
            Url::parse("test://bucket/object").unwrap(),
            &redirect_to(origin.url("object")),
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: None,
            }),
            &retry::RetryConfig::NONE,
            None,
        )
        .await
        .unwrap();
        let error = read.stream.try_collect::<Vec<_>>().await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        let requests = origin.requests();
        assert_eq!(requests.len(), 1, "a weak ETag must not guard a resume");
        assert_eq!(requests[0].header("if-match"), None);
    }

    #[tokio::test]
    async fn declared_strong_etag_resumes_a_truncated_part_without_if_match() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            etag: None,
            faults: vec![RangeFault::TruncatePart(1)],
            ..origin_config()
        })
        .await;
        let redirect = redirect_with_identity(origin.url("object"), "omni1-a");
        assert_eq!(body(&direct(), &redirect, None).await.unwrap(), OBJECT);
        let requests = origin.requests();
        assert_eq!(origin.ranged_request_count(), 10);
        assert!(
            requests
                .iter()
                .any(|r| r.range == Some((PART + PART / 2, Some(2 * PART - 1))))
        );
        assert!(requests.iter().all(|r| r.header("if-match").is_none()));
    }

    #[tokio::test]
    async fn changed_declared_etag_on_part_remint_is_object_modified() {
        for wire_etag in [None, Some("v1".to_owned())] {
            let origin = RangeOrigin::spawn(RangeOriginConfig {
                etag: wire_etag,
                faults: vec![RangeFault::Forbid403OnPart(1)],
                ..origin_config()
            })
            .await;
            let original = redirect_with_identity(origin.url("object"), "omni1-a");
            let fresh = redirect_with_identity(origin.url("object"), "omni1-b");
            let error = body(&direct(), &original, Some(mint(fresh)))
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::ObjectModified);
            let requests = origin.requests();
            assert_eq!(
                requests.len(),
                2,
                "renewal fails before another HTTP request"
            );
            assert_eq!(requests[1].range, Some((PART, Some(2 * PART - 1))));
        }
    }

    #[tokio::test]
    async fn whole_object_checksum_detects_a_corrupt_later_part() {
        use sha2::{Digest, Sha256};
        let header = "x-amz-checksum-sha256";
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            extra_headers: vec![(header.into(), format!("{:x}", Sha256::digest(OBJECT)))],
            faults: vec![RangeFault::CorruptPart(3)],
            ..origin_config()
        })
        .await;
        let mut redirect = redirect_to(origin.url("object"));
        redirect.response_parsing.content_checksum_header = Some(header.into());
        redirect.response_parsing.content_checksum_algorithm = Some(ChecksumAlgorithm::sha256());
        let error = body(&direct(), &redirect, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ContentChecksumMismatch);
        assert_eq!(origin.ranged_request_count(), 9);
    }

    #[tokio::test]
    async fn stalled_part_keeps_prefetch_bounded_and_allows_a_second_read() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::StallPart(1)],
            ..origin_config()
        })
        .await;
        let transport = direct();
        let a = redirect_to(origin.url("a"));
        let b = redirect_to(origin.url("b"));
        let second = async {
            // A fills its window and waits on the stalled first part. The
            // completed parts behind it must release their origin permits.
            while origin.ranged_request_count() < SETTINGS.max_in_flight as usize {
                sleep(Duration::from_millis(1)).await;
            }
            let bytes = body(&transport, &b, None).await.unwrap();
            assert!(
                origin
                    .requests()
                    .iter()
                    .any(|request| request.target == "/b" && request.range.is_some()),
                "B must acquire a ranged GET permit while A is still stalled"
            );
            bytes
        };
        tokio::select! {
            result = body(&transport, &a, None) => panic!("stalled read completed: {result:?}"),
            result = timeout(HANG_GUARD, second) => {
                assert_eq!(result.expect("second read can claim permits"), OBJECT);
            }
        }
        let prefetched = origin
            .requests()
            .iter()
            .filter(|r| r.target == "/a" && r.range.is_some())
            .count();
        assert_eq!(prefetched, SETTINGS.max_in_flight as usize);
    }

    #[tokio::test]
    async fn dropping_after_one_chunk_disconnects_the_probe_and_stops_requests() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::StallPart(1)],
            ..origin_config()
        })
        .await;
        let transport = direct();
        let mut first = open(&transport, &redirect_to(origin.url("a")), None).await;
        let chunk = first.next().await.unwrap().unwrap();
        assert!(!chunk.is_empty());
        timeout(HANG_GUARD, async {
            while origin.in_flight_ranged() == 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the first read has a live probe");
        let requests = origin.requests();
        assert_eq!(requests.len(), 2);
        drop(first);
        timeout(HANG_GUARD, async {
            while origin.in_flight_ranged() != 0 {
                sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("dropping the stream disconnects the stalled request");
        sleep(Duration::from_millis(50)).await;
        assert_eq!(origin.requests(), requests);
    }

    #[tokio::test]
    async fn a_truncated_original_finishes_the_slow_probes_grant_renewal() {
        use futures::TryStreamExt;
        use std::sync::atomic::AtomicUsize;

        let stale = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![
                RangeFault::TruncateAfterFirstByte(1),
                RangeFault::Forbid403OnPart(2),
                RangeFault::Forbid403OnPart(3),
            ],
            ..origin_config()
        })
        .await;
        let fresh = RangeOrigin::spawn(origin_config()).await;
        let renewed = redirect_with_identity(fresh.url("object"), "object-a");
        let release = Arc::new(tokio::sync::Notify::new());
        let resumed = Arc::new(tokio::sync::Notify::new());
        let calls = Arc::new(AtomicUsize::new(0));
        let mint: RedirectMint = {
            let release = release.clone();
            let calls = calls.clone();
            let resumed = resumed.clone();
            Arc::new(move || {
                let renewed = renewed.clone();
                let release = release.clone();
                calls.fetch_add(1, Ordering::Relaxed);
                let resumed = resumed.clone();
                let probe_task = tokio::task::try_id();
                Box::pin(async move {
                    let grant = release.notified();
                    tokio::pin!(grant);
                    futures::future::poll_fn(|cx| {
                        if tokio::task::try_id() != probe_task {
                            resumed.notify_one();
                        }
                        grant.as_mut().poll(cx)
                    })
                    .await;
                    Ok(renewed)
                })
            })
        };

        let mut stream = follow_read_redirect_streaming_with_transport(
            &direct(),
            Url::parse("test://bucket/object").unwrap(),
            &redirect_with_identity(stale.url("object"), "object-a"),
            None,
            Some(&ByteRange {
                start: 0,
                end_inclusive: None,
            }),
            &retry::RetryConfig::NONE,
            Some(mint),
        )
        .await
        .unwrap()
        .stream;
        let first = timeout(HANG_GUARD, stream.try_next())
            .await
            .expect("the original prefix is readable while the producer renews the probe grant")
            .unwrap()
            .unwrap();
        assert_eq!(first, &OBJECT[..1]);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        let mut rest = Box::pin(stream.try_collect::<Vec<_>>());
        // Wait until the original resume polls the very same renewal. Releasing
        // it sooner could let the probe commit and finish with bounded parts.
        tokio::select! {
            result = &mut rest => panic!("read ended before renewal: {result:?}"),
            waiting = timeout(HANG_GUARD, resumed.notified()) => {
                waiting.expect("resume takes over the probe's outstanding producer request");
            }
        }
        release.notify_one();
        let rest = timeout(HANG_GUARD, rest)
            .await
            .expect("resume completes after the producer responds")
            .unwrap();
        assert_eq!(rest.concat(), &OBJECT[1..]);
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(stale.ranged_request_count(), 2);
        let requests = fresh.requests();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0].range, Some((1, None)));
    }

    #[tokio::test]
    async fn a_cache_routed_part_finishes_even_without_a_token_waiter() {
        let cache = ContentCache::parse("http://127.0.0.1:1", true).unwrap();
        let transport = RedirectTransport::with_parallel_reads(Some(cache), SETTINGS).unwrap();
        let state = LiveRedirect::new(redirect_with_identity(
            "https://cdn.example/object".into(),
            "object-a",
        ));
        let range = ByteRange {
            start: PART,
            end_inclusive: Some(2 * PART - 1),
        };
        let switch = CancellationToken::new();
        let result = timeout(
            HANG_GUARD,
            send_live_redirect(
                &transport,
                &state,
                None,
                &RouteAdmission::default(),
                Some(&range),
                None,
                Some(&switch),
            ),
        )
        .await
        .expect("the sender completes the handoff");
        assert!(
            matches!(result, Err(retry::RetryStep::Failed(e)) if e.code() == ErrorCode::Cancelled)
        );
        assert!(switch.is_cancelled());
    }

    #[tokio::test]
    async fn a_part_reminted_onto_the_cache_resumes_the_suffix_in_one_request() {
        let stale = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(2)],
            ..origin_config()
        })
        .await;
        let cached = RangeOrigin::spawn(origin_config()).await;
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: cached.endpoint().into(),
        });
        let cache = ContentCache::parse(proxy.endpoint(), true).unwrap();
        let transport = RedirectTransport::with_parallel_reads(Some(cache), SETTINGS).unwrap();
        let mut original = redirect_with_identity(stale.url("object"), "object-a");
        original
            .request
            .headers
            .push(("Authorization".into(), "Bearer direct".into()));
        let fresh = redirect_with_identity(
            cached.url("object").replacen("http://", "https://", 1),
            "object-a",
        );
        assert_eq!(
            body(&transport, &original, Some(mint(fresh)))
                .await
                .unwrap(),
            OBJECT
        );
        assert_eq!(proxy.hits(), 1);
        let requests = cached.requests();
        assert_eq!(requests.len(), 1);
        let (offset, end) = requests[0].range.unwrap();
        assert!(offset >= PART && offset < OBJECT.len() as u64);
        assert_eq!(end, Some(OBJECT.len() as u64 - 1));
        assert_eq!(requests[0].header("if-match"), Some("\"v1\""));
    }

    #[tokio::test]
    async fn terminal_forbidden_body_holds_the_only_origin_slot() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};

        async fn accept_range(listener: &TcpListener) -> TcpStream {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut headers = Vec::new();
            while !headers.ends_with(b"\r\n\r\n") {
                headers.push(socket.read_u8().await.unwrap());
            }
            assert!(ovstorage_plugin_test::request_has_header(
                &String::from_utf8(headers).unwrap(),
                "range",
                "bytes=4-7",
            ));
            socket
        }

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let redirect = redirect_to(format!("http://{}/object", listener.local_addr().unwrap()));
        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                max_in_flight: 1,
                ..SETTINGS
            },
        )
        .unwrap();
        let slots = transport
            .parallel()
            .semaphore_for(&redirect_resource_url(&redirect));
        let state = LiveRedirect::new(redirect);
        let admission = RouteAdmission::default();
        let range = ByteRange {
            start: 4,
            end_inclusive: Some(7),
        };
        let switch = CancellationToken::new();
        let send = || {
            send_live_redirect(
                &transport,
                &state,
                None,
                &admission,
                Some(&range),
                None,
                Some(&switch),
            )
        };
        let client = async {
            let (response, _) = send().await.ok().expect("403 headers");
            assert_eq!(response.status(), reqwest::StatusCode::FORBIDDEN);
            assert_eq!(slots.available_permits(), 0);
            let (error, second) = tokio::join!(redirect_read_failure(response), send());
            assert_eq!(error.code(), ErrorCode::AuthRequired);
            assert_eq!(
                second.ok().expect("second range").0.status(),
                reqwest::StatusCode::PARTIAL_CONTENT
            );
        };
        let server = async {
            let mut first = accept_range(&listener).await;
            let body = b"<Error><Code>InvalidToken</Code></Error>";
            let head = format!(
                "HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            );
            first.write_all(head.as_bytes()).await.unwrap();
            assert!(
                timeout(Duration::from_millis(50), listener.accept())
                    .await
                    .is_err()
            );
            first.write_all(body).await.unwrap();
            let mut second = accept_range(&listener).await;
            second.write_all(b"HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 4-7/8\r\nContent-Length: 4\r\n\r\ntail").await.unwrap();
        };
        timeout(HANG_GUARD, async { tokio::join!(server, client) })
            .await
            .expect("the second request starts once the error body finishes");
    }

    #[tokio::test]
    async fn a_pending_remint_releases_the_only_origin_slot() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(2)],
            ..origin_config()
        })
        .await;
        let transport = RedirectTransport::with_parallel_reads(
            None,
            ParallelReadConfig {
                max_in_flight: 1,
                ..SETTINGS
            },
        )
        .unwrap();
        let first = redirect_with_identity(origin.url("first"), "object-a");
        let fresh = redirect_with_identity(origin.url("renewed"), "object-a");
        let second = redirect_to(origin.url("second"));
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let mint: RedirectMint = {
            let started = started.clone();
            let release = release.clone();
            Arc::new(move || {
                let fresh = fresh.clone();
                let release = release.clone();
                started.notify_one();
                Box::pin(async move {
                    release.notified().await;
                    Ok(fresh)
                })
            })
        };
        let other_read = async {
            started.notified().await;
            let first_ranges: Vec<_> = origin
                .requests()
                .into_iter()
                .filter(|r| r.target == "/first")
                .filter_map(|r| r.range)
                .collect();
            let [probe, rejected] = first_ranges.as_slice() else {
                panic!("expected a successful probe and a rejected committed part");
            };
            assert_eq!(rejected.0, probe.1.unwrap() + 1);
            assert!(rejected.1.is_some());
            let bytes = body(&transport, &second, None).await.unwrap();
            assert_eq!(bytes, OBJECT);
            assert!(
                origin
                    .requests()
                    .iter()
                    .any(|r| r.target == "/second" && matches!(r.range, Some((_, Some(_)))))
            );
            release.notify_one();
            *rejected
        };
        let (result, rejected) = timeout(HANG_GUARD, async {
            tokio::join!(body(&transport, &first, Some(mint)), other_read)
        })
        .await
        .expect("the second read completes while re-minting is paused");
        assert_eq!(result.unwrap(), OBJECT);
        assert!(
            origin
                .requests()
                .iter()
                .any(|r| r.target == "/renewed" && r.range == Some(rejected)),
            "the renewed grant served the rejected range"
        );
    }

    #[tokio::test]
    async fn reminted_parts_share_the_replacement_origins_permits() {
        let first = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(1)],
            ..origin_config()
        })
        .await;
        let second = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![RangeFault::Forbid403OnPart(1)],
            ..origin_config()
        })
        .await;
        let fresh = RangeOrigin::spawn(origin_config()).await;
        let transport = direct();
        let a = redirect_with_identity(first.url("a"), "object-a");
        let b = redirect_with_identity(second.url("b"), "object-b");
        let (a, b) = tokio::join!(
            body(
                &transport,
                &a,
                Some(mint(redirect_with_identity(fresh.url("a"), "object-a")))
            ),
            body(
                &transport,
                &b,
                Some(mint(redirect_with_identity(fresh.url("b"), "object-b")))
            ),
        );
        assert_eq!(a.unwrap(), OBJECT);
        assert_eq!(b.unwrap(), OBJECT);
        assert_eq!(fresh.ranged_request_count(), 18);
        assert!((2..=SETTINGS.max_in_flight as usize).contains(&fresh.max_in_flight_ranged()));
    }

    #[tokio::test]
    async fn cache_routed_follow_sends_one_whole_request_through_the_proxy() {
        let origin = RangeOrigin::spawn(origin_config()).await;
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: origin.endpoint().into(),
        });
        let cache = ContentCache::parse(proxy.endpoint(), true).unwrap();
        let transport = RedirectTransport::with_parallel_reads(Some(cache), SETTINGS).unwrap();
        let redirect = redirect_to(origin.url("object").replacen("http://", "https://", 1));
        assert_eq!(body(&transport, &redirect, None).await.unwrap(), OBJECT);
        assert_eq!(proxy.hits(), 1);
        assert_eq!(origin.requests().len(), 1);
        assert_eq!(origin.ranged_request_count(), 0);
    }

    #[test]
    fn direct_and_redirected_metadata_require_an_unambiguous_date() {
        const VALID: &str = "Wed, 21 Oct 2015 07:29:00 GMT";
        let valid = VALID.as_bytes();
        let recent = b"Wed, 21 Oct 2015 07:28:01 GMT".as_slice();
        let malformed = b"not-an-http-date".as_slice();
        let non_ascii = b"\xff".as_slice();
        type DateCase<'a> = (&'a [&'a [u8]], Option<&'a str>);
        let cases: &[DateCase<'_>] = &[
            (&[], None),
            (&[valid], Some(VALID)),
            (&[valid, valid], Some(VALID)),
            (&[valid, recent], Some("")),
            (&[recent, valid], Some("")),
            (&[malformed], Some("")),
            (&[valid, malformed], Some("")),
            (&[malformed, valid], Some("")),
            (&[non_ascii], Some("")),
            (&[valid, non_ascii], Some("")),
            (&[non_ascii, valid], Some("")),
        ];
        for &(dates, expected) in cases {
            let mut headers = HeaderMap::new();
            headers.insert("content-length", HeaderValue::from_static("10"));
            headers.insert(
                "last-modified",
                HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
            );
            for value in dates {
                headers.append(
                    reqwest::header::DATE,
                    HeaderValue::from_bytes(value).unwrap(),
                );
            }
            let direct = crate::headers_to_metadata(crate::response_headers(&headers));
            assert_eq!(
                direct.get("date").map(String::as_str),
                expected,
                "{dates:?}"
            );

            let result = RedirectResult {
                status_code: 200,
                captured_headers: response_headers(&headers),
                captured_body: Vec::new(),
            };
            for system_metadata_headers in [vec![], vec!["Date".into()]] {
                let parsing = ResponseParsing {
                    system_metadata_headers,
                    ..Default::default()
                };
                let info = redirect_info_from_result(
                    Url::parse("test://mount/object").unwrap(),
                    &parsing,
                    &result,
                    false,
                );
                assert_eq!(
                    info.system_metadata
                        .as_ref()
                        .and_then(|metadata| metadata.get("date"))
                        .map(String::as_str),
                    expected,
                    "{dates:?}"
                );
            }
        }
    }

    #[test]
    fn direct_and_redirected_metadata_require_an_unambiguous_last_modified() {
        const VALID: &str = "Wed, 21 Oct 2015 07:28:00 GMT";
        let valid = VALID.as_bytes();
        let other = b"Wed, 21 Oct 2015 07:28:01 GMT".as_slice();
        let malformed = b"not-an-http-date".as_slice();
        let non_ascii = b"\xff".as_slice();
        let empty = b"".as_slice();
        type ModifiedCase<'a> = (&'a [&'a [u8]], Option<&'a str>);
        let cases: &[ModifiedCase<'_>] = &[
            (&[], None),
            (&[valid], Some(VALID)),
            (&[valid, valid], Some(VALID)),
            (&[valid, other], Some("")),
            (&[other, valid], Some("")),
            (&[malformed], Some("")),
            (&[malformed, malformed], Some("")),
            (&[valid, malformed], Some("")),
            (&[malformed, valid], Some("")),
            (&[non_ascii], Some("")),
            (&[non_ascii, non_ascii], Some("")),
            (&[valid, non_ascii], Some("")),
            (&[non_ascii, valid], Some("")),
            (&[empty], Some("")),
            (&[valid, empty], Some("")),
            (&[empty, valid], Some("")),
        ];
        for &(modified, expected) in cases {
            let expected_mtime = expected.and_then(|value| httpdate::parse_http_date(value).ok());
            let mut headers = HeaderMap::new();
            headers.insert("content-length", HeaderValue::from_static("10"));
            headers.insert(
                reqwest::header::DATE,
                HeaderValue::from_static("Wed, 21 Oct 2015 07:29:00 GMT"),
            );
            for value in modified {
                headers.append(
                    reqwest::header::LAST_MODIFIED,
                    HeaderValue::from_bytes(value).unwrap(),
                );
            }
            let direct = crate::response_headers(&headers);
            assert_eq!(
                direct.get("last-modified").map(String::as_str),
                expected,
                "direct {modified:?}"
            );
            assert_eq!(
                crate::identity_from_headers(&direct, None, None).mtime,
                expected_mtime,
                "direct {modified:?}"
            );

            let result = RedirectResult {
                status_code: 200,
                captured_headers: response_headers(&headers),
                captured_body: Vec::new(),
            };
            // Redirect capture keeps one unambiguous ASCII value verbatim for
            // the producer's `mtime_format`; the default format still rejects
            // a value that is not an HTTP-date.
            let unambiguous = modified
                .first()
                .filter(|first| modified.iter().all(|value| value == *first))
                .and_then(|first| std::str::from_utf8(first).ok())
                .filter(|value| value.is_ascii());
            let expected_raw = (!modified.is_empty()).then(|| unambiguous.unwrap_or(""));
            assert_eq!(
                header_value(&result.captured_headers, Some("last-modified")),
                expected_raw,
                "redirect {modified:?}"
            );
            for system_metadata_headers in [vec![], vec!["Last-Modified".into()]] {
                let parsing = ResponseParsing {
                    system_metadata_headers,
                    ..Default::default()
                };
                let info = redirect_info_from_result(
                    Url::parse("test://mount/object").unwrap(),
                    &parsing,
                    &result,
                    false,
                );
                assert_eq!(info.mtime, expected_mtime, "redirect {modified:?}");
            }
        }
    }

    #[tokio::test]
    async fn etagless_redirect_keeps_date_for_the_implicit_age_guard() {
        use std::io::{Read as _, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 2048];
            let _ = stream.read(&mut buf);
            let reply = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Length: 10\r\n",
                "Last-Modified: Wed, 21 Oct 2015 07:28:00 GMT\r\n",
                "Date: Wed, 21 Oct 2015 07:29:00 GMT\r\n",
                "Connection: close\r\n\r\n",
                "helloworld"
            );
            stream.write_all(reply.as_bytes()).unwrap();
        });

        let transport = RedirectTransport::new(None).unwrap();
        let redirect = redirect_to(format!("http://{addr}/object"));
        let logical = ovstorage_plugin::Url::parse("test://mount/object").unwrap();
        let mut plain = super::follow_read_redirect_streaming_with_transport(
            &transport,
            logical,
            &redirect,
            None,
            None,
            &crate::retry::RetryConfig::default(),
            None,
        )
        .await
        .unwrap();
        let mut plain_bytes = Vec::new();
        while let Some(chunk) = futures::StreamExt::next(&mut plain.stream).await {
            plain_bytes.extend_from_slice(&chunk.unwrap());
        }
        assert_eq!(plain_bytes, b"helloworld");
        assert_eq!(
            plain
                .info
                .system_metadata
                .as_ref()
                .and_then(|meta| meta.get("date"))
                .map(String::as_str),
            Some("Wed, 21 Oct 2015 07:29:00 GMT"),
            "etag-less size+mtime redirect must preserve HTTP Date for RFC 9110 §8.8.2.2 age check"
        );
        server.join().unwrap();
    }
}
