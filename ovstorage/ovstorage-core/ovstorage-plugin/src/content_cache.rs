// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared policy for routing storage-origin HTTP requests through a content cache.

/// Shared reqwest transport mechanics for cache-aware plugins.
#[cfg(feature = "content-cache-http")]
pub mod reqwest;

use std::collections::HashMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use url::Url;

use crate::{ConfigField, ConfigFieldKind, ConfigValue, Error, ErrorCode, Result};

pub use ovstorage_layer::content_cache::{
    TLS_VERIFY_KEY, URL_KEY, declares_fields, is_host_owned_key,
};

/// Decode a whole-object S3 checksum from an SDK response or redirect header.
/// Composite checksums describe the multipart layout and cannot verify the object bytes.
pub fn parse_s3_checksum(
    algorithm: &str,
    raw: &str,
    checksum_type: Option<&str>,
) -> Option<Vec<u8>> {
    use base64::{Engine, engine::general_purpose::STANDARD};

    if checksum_type.is_some_and(|kind| !kind.trim().eq_ignore_ascii_case("FULL_OBJECT")) {
        return None;
    }
    let length = match algorithm {
        "crc32" | "crc32c" => 4,
        "crc64nvme" | "xxhash64" | "xxhash3" => 8,
        "md5" | "xxhash128" => 16,
        "sha1" => 20,
        "sha256" => 32,
        "sha512" => 64,
        _ => return None,
    };
    let bytes = STANDARD.decode(raw.trim()).ok()?;
    (bytes.len() == length).then_some(bytes)
}

/// Decide source routing from backend descriptors, preserving probe failures
/// only when an eligible backend could own the source.
///
/// # Errors
/// Propagates the root lookup error when cache routing requires its identity.
pub fn source_is_cache_eligible(
    kinds: &[crate::LayerKindDescriptor],
    root: &Result<crate::RootInfo>,
) -> Result<bool> {
    let eligible: Vec<_> = kinds
        .iter()
        .filter(|kind| {
            kind.layer_type == crate::LayerType::Backend && declares_fields(&kind.config_schema)
        })
        .collect();
    if eligible.is_empty() {
        return Ok(false);
    }
    let root = root.as_ref().map_err(Clone::clone)?;
    Ok(eligible.iter().any(|kind| kind.kind == root.layer_kind))
}

/// cbindgen:ignore
/// The redirect follower's default maximum number of attempts for a read it
/// routes through the content cache. No other retry budget depends on it.
pub const RETRY_MAX_ATTEMPTS: u32 = 8;

/// cbindgen:ignore
/// The redirect follower's default maximum delay between attempts of a read it
/// routes through the content cache.
pub const RETRY_MAX_DELAY_MS: u64 = 5_000;

/// cbindgen:ignore
/// Recommended connect timeout, in milliseconds, for the proxy hop of a
/// cache-routed client.
///
/// The host owns retries. A short connection bound detects an unreachable
/// proxy without constraining response time after the connection is open.
pub const CONNECT_TIMEOUT_MS: u64 = 5_000;

/// cbindgen:ignore
/// [`CONNECT_TIMEOUT_MS`] as a [`Duration`], for HTTP client builders.
pub const CONNECT_TIMEOUT: Duration = Duration::from_millis(CONNECT_TIMEOUT_MS);

/// cbindgen:ignore
/// Config key through which a test raises the proxy hop's connect budget
/// above [`CONNECT_TIMEOUT`]; see [`connect_timeout_from_config`].
#[doc(hidden)]
pub const TEST_CONNECT_TIMEOUT_KEY: &str = "__test_content_cache_connect_timeout_ms";

/// cbindgen:ignore
/// The proxy hop's connect budget for a cache-routed client:
/// [`CONNECT_TIMEOUT`] unless [`TEST_CONNECT_TIMEOUT_KEY`] sets it.
///
/// The key exists for tests whose subject is not this budget but whose proxy
/// hop crosses it: under an instrumented build a loopback connect and TLS
/// handshake can take longer than the budget, and the test then sees a dead
/// proxy where it set up a live one. It is accepted only when `cache` names a
/// loopback proxy, the one property every plugin's fixtures share, so no
/// configuration that reaches a real cache can change the budget.
///
/// # Errors
///
/// [`ErrorCode::InvalidArgument`] when the key is set without a cache, with a
/// cache that is not loopback, or to anything but a positive integer.
#[doc(hidden)]
pub fn connect_timeout_from_config(
    config: &HashMap<String, ConfigValue>,
    cache: Option<&ContentCache>,
) -> Result<Duration> {
    let Some(value) = config.get(TEST_CONNECT_TIMEOUT_KEY) else {
        return Ok(CONNECT_TIMEOUT);
    };
    if !cache.is_some_and(|cache| proxy_is_loopback(&cache.proxy)) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{TEST_CONNECT_TIMEOUT_KEY}` is only supported with a loopback `{URL_KEY}`"),
        ));
    }
    match value {
        ConfigValue::Int(millis) if *millis > 0 => Ok(Duration::from_millis(*millis as u64)),
        _ => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{TEST_CONNECT_TIMEOUT_KEY}` must be a positive integer"),
        )),
    }
}

fn proxy_is_loopback(proxy: &Url) -> bool {
    match proxy.host() {
        Some(url::Host::Ipv4(address)) => address.is_loopback(),
        Some(url::Host::Ipv6(address)) => address.is_loopback(),
        Some(url::Host::Domain(domain)) => domain.eq_ignore_ascii_case("localhost"),
        None => false,
    }
}

/// cbindgen:ignore
/// Time from request start to cache response headers, then idle time between
/// body chunks. This exceeds the reference proxy's five-second cache-lock wait.
/// It is not a total duration limit on streamed content.
pub const CACHE_READ_TIMEOUT: Duration = Duration::from_secs(30);

/// Validated content-cache proxy configuration.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContentCache {
    /// Forward-proxy endpoint used for eligible storage-origin reads.
    pub proxy: Url,
    /// Whether certificates presented on an HTTPS proxy hop are verified.
    pub tls_verify: bool,
}

impl ContentCache {
    /// Parse and validate a content-cache proxy URL.
    ///
    /// # Errors
    ///
    /// Returns [`ErrorCode::InvalidArgument`] unless `url` is an HTTP(S) URL
    /// with a host and no user information, query, or fragment.
    pub fn parse(url: &str, tls_verify: bool) -> Result<Self> {
        let proxy = Url::parse(url).map_err(|error| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("invalid content-cache URL: {error}"),
            )
        })?;

        if !matches!(proxy.scheme(), "http" | "https") {
            return Err(invalid_proxy_url(
                "content-cache URL scheme must be http or https",
            ));
        }
        if proxy.host().is_none() {
            return Err(invalid_proxy_url("content-cache URL must include a host"));
        }
        if proxy_has_userinfo(url, &proxy) {
            return Err(invalid_proxy_url(
                "content-cache URL must not include user information",
            ));
        }
        if proxy.query().is_some() {
            return Err(invalid_proxy_url(
                "content-cache URL must not include a query",
            ));
        }
        if proxy.fragment().is_some() {
            return Err(invalid_proxy_url(
                "content-cache URL must not include a fragment",
            ));
        }

        if proxy.scheme() == "https" && !tls_verify {
            // Every backend's cache-routed client honours this by accepting any
            // certificate on the proxy hop; the host and each connection parse
            // the table, so this fires a few times per process, which is the
            // right weight for a deliberately weakened trust decision.
            tracing::warn!(
                proxy = %proxy,
                "content-cache proxy-hop TLS certificate verification is disabled; cache-routed \
                 clients trust whatever certificate this endpoint presents"
            );
        }

        Ok(Self { proxy, tls_verify })
    }

    /// Read content-cache settings from a flat connection or layer config.
    ///
    /// TLS verification defaults to enabled. Supplying
    /// [`TLS_VERIFY_KEY`] without [`URL_KEY`], or giving either key the wrong
    /// value type, returns [`ErrorCode::InvalidArgument`].
    pub fn from_config(config: &HashMap<String, ConfigValue>) -> Result<Option<Self>> {
        let Some(url_value) = config.get(URL_KEY) else {
            if config.contains_key(TLS_VERIFY_KEY) {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("`{TLS_VERIFY_KEY}` requires `{URL_KEY}`"),
                ));
            }
            return Ok(None);
        };

        let ConfigValue::String(url) = url_value else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("`{URL_KEY}` must be a string"),
            ));
        };
        let tls_verify = match config.get(TLS_VERIFY_KEY) {
            None => true,
            Some(ConfigValue::Bool(value)) => *value,
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("`{TLS_VERIFY_KEY}` must be a boolean"),
                ));
            }
        };

        Self::parse(url, tls_verify).map(Some)
    }
}

fn invalid_proxy_url(message: &'static str) -> Error {
    Error::new(ErrorCode::InvalidArgument, message)
}

fn proxy_has_userinfo(raw_url: &str, proxy: &Url) -> bool {
    if !proxy.username().is_empty() || proxy.password().is_some() {
        return true;
    }

    // `url::Url` normalizes an explicitly empty userinfo component away, so
    // inspect the original authority for the otherwise-lost `@` delimiter.
    let Some((_, remainder)) = raw_url.split_once("://") else {
        return false;
    };
    let authority_end = remainder
        .find(['/', '\\', '?', '#'])
        .unwrap_or(remainder.len());
    remainder[..authority_end].contains('@')
}

/// Return the URL sent through the content cache after signing is complete.
///
/// HTTPS origin URLs become HTTP so the cache receives a cleartext proxy hop.
/// All other schemes and all remaining URL components stay unchanged.
///
/// HTTPS origins on explicit port 80 are rejected: changing the scheme would
/// normalize away the port and change the signed authority.
pub fn transmit_url(origin: &Url) -> Result<Url> {
    if origin.scheme() == "https" && origin.port() == Some(80) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "content-cache transport cannot preserve an HTTPS origin's explicit port 80",
        ));
    }
    let mut transmit = origin.clone();
    if transmit.scheme() == "https" {
        transmit
            .set_scheme("http")
            .expect("http is valid wherever https is valid");
    }
    Ok(transmit)
}

/// Validity window of a presigned (or SAS-signed) read URL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PresignWindow {
    /// Signing time stamped into the URL (`X-Amz-Date`, `X-Goog-Date`, or the
    /// implied SAS start).
    pub start: SystemTime,
    /// Lifetime stamped into the URL (`X-Amz-Expires`, `X-Goog-Expires`, or
    /// the SAS `se` offset from `start`).
    pub expires_in: Duration,
}

impl PresignWindow {
    /// Instant after which the URL is no longer valid.
    pub fn expires_at(&self) -> SystemTime {
        self.start + self.expires_in
    }
}

/// Choose the validity window for a presigned read URL minted at `now` with
/// lifetime `ttl`.
///
/// Without a content cache the window is per request: `[now, now + ttl]`.
/// With one, the window is aligned to `ttl`-sized epochs the way
/// storage-core's `ExpirationNormalizer` does: `start` is the beginning of the
/// epoch containing `now` and the URL is valid for two epochs. Every client,
/// process, and replica minting a read URL for the same object within an epoch
/// therefore produces the same URL, so a shared cache keyed on the request URI
/// (UCC's nginx keys on `$request_uri`) can serve repeat reads instead of
/// storing one entry per signing second. Validity is at least `ttl` and at
/// most `2 * ttl`.
///
/// Only read URLs should use the cache-aligned window: a content cache never
/// stores a write, so write presigns keep the per-request window.
///
/// A zero `ttl` or a clock before the Unix epoch falls back to the
/// per-request window.
pub fn presign_window(
    cache: Option<&ContentCache>,
    now: SystemTime,
    ttl: Duration,
) -> PresignWindow {
    let per_request = PresignWindow {
        start: now,
        expires_in: ttl,
    };
    if cache.is_none() {
        return per_request;
    }
    let ttl_secs = ttl.as_secs();
    if ttl_secs == 0 {
        return per_request;
    }
    let Ok(since_epoch) = now.duration_since(UNIX_EPOCH) else {
        return per_request;
    };
    let epoch_start = since_epoch.as_secs() / ttl_secs * ttl_secs;
    PresignWindow {
        start: UNIX_EPOCH + Duration::from_secs(epoch_start),
        expires_in: Duration::from_secs(ttl_secs * 2),
    }
}

/// Whether an HTTP header name reaches the origin through the content cache.
///
/// nginx validates request header names before proxying and, under its default
/// `ignore_invalid_headers on`, silently drops any header whose name holds a
/// byte outside ASCII letters, digits, and `-`. The reference UCC `nginx.conf`
/// additionally sets `underscores_in_headers on`, so `_` survives as well. The
/// drop is invisible from both ends: the client sends the header, the origin
/// never sees it, and a request whose signature covers the missing header
/// (an S3 or Azure metadata key with a `.` in it, say) fails with a 403 that
/// comes and goes with the route that served it. Callers use this rule to
/// reject `.`-bearing keys and every other non-token byte (spaces, control
/// characters, non-ASCII) before the request leaves the process.
pub fn header_name_survives_proxy(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

/// Storage request categories that determine routing and cache semantics.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RequestClass {
    Data,
    Metadata,
    Write,
    ControlPlane,
}

/// HTTP route selected for a storage request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Route {
    ContentCache,
    Direct,
}

impl RequestClass {
    /// Select the transport route for a request of this class that carries
    /// no credential in its headers: [`Self::route_for`] with
    /// `header_authorized` false.
    pub const fn route(self) -> Route {
        self.route_for(false)
    }

    /// Select the transport route for a request of this class.
    /// `header_authorized` says whether the request's grant travels in its
    /// headers: a bearer, Basic, or Shared Key `Authorization`, an API-key
    /// header, a cookie.
    ///
    /// This is the content cache's one isolation rule. Writes stay direct
    /// because a content cache is a read path, and control-plane and token
    /// requests stay direct to keep authentication and service coordination
    /// outside the data proxy. Metadata reads take the content cache whether
    /// or not a header authorizes them, and carry
    /// [`Self::cache_control`]'s `no-cache, no-store`, so the cache never
    /// serves or stores an answer about an object's current state.
    ///
    /// Payload reads split on where the grant travels. A shared cache keys a
    /// stored response on method, host, request URI, `Range`, and the
    /// conditional headers, never on `Authorization` or any other request
    /// header; the reference UCC nginx's `proxy_cache_key` is exactly that
    /// list. A payload authorized by its headers would therefore be stored
    /// under a key every other principal can present, so it can never be
    /// cached. Sending it through the cache anyway would gain nothing and
    /// would hand the credential to the proxy hop, which is cleartext on an
    /// `http://` cache. Such a payload goes direct to the origin.
    ///
    /// A payload whose grant is in the URL takes the cache: an S3 presign, an
    /// Azure SAS, a GCS V4 signature, a Hugging Face CDN URL, or the HTTP
    /// backend's `signed_query`. So does an anonymous payload. Which of them
    /// the cache stores is its own policy: usd-content-cache's default keeps
    /// only a read carrying `If-Match`, keyed with it, so a read pinned to an
    /// etag is served from the cache on repeat and an unpinned one is fetched
    /// fresh.
    ///
    /// A client applies the rule before it chooses the client a request is
    /// sent on. The reqwest transport's `route` recognises `Authorization` on
    /// a built request whoever attached it. A client whose credentials travel
    /// under other header names says so, because only the client knows which
    /// of its headers carry a credential. The transport's `prepare_transmit`
    /// refuses a payload that carries `Authorization` on the cache route.
    pub const fn route_for(self, header_authorized: bool) -> Route {
        match self {
            Self::Data if header_authorized => Route::Direct,
            Self::Data | Self::Metadata => Route::ContentCache,
            Self::Write | Self::ControlPlane => Route::Direct,
        }
    }

    /// Select the transport route for a request of this class to `origin`:
    /// [`Self::route_for`] for an `https` origin, and direct for any other.
    ///
    /// The cache hop carries an `https` origin as `http` ([`transmit_url`]),
    /// and the cache chooses the scheme it fetches with: the CI stand-in
    /// always fetches over `https`, and usd-content-cache fetches with the
    /// scheme of the client's own connection to it. A plain-`http` origin
    /// looks the same on that hop as a rewritten `https` one, so no cache can
    /// tell that it must fetch it over `http`. Such an origin goes direct,
    /// which is the hop it had without a cache.
    pub fn route_to(self, origin: &Url, header_authorized: bool) -> Route {
        if origin.scheme() != "https" {
            return Route::Direct;
        }
        self.route_for(header_authorized)
    }

    /// Return the `Cache-Control` policy a request of this class carries on
    /// the cache route. Only metadata has one: header authorization never
    /// changes it, because a header-authorized payload never takes the cache
    /// route ([`Self::route_for`]).
    pub const fn cache_control(self) -> Option<&'static str> {
        match self {
            Self::Metadata => Some(NO_STORE),
            Self::Data | Self::Write | Self::ControlPlane => None,
        }
    }
}

/// cbindgen:ignore
/// Rust-only `Cache-Control` value that keeps a cache-routed response out of
/// the cache: nginx bypasses the lookup and does not store the answer.
const NO_STORE: &str = "no-cache, no-store";

/// Bounded `route` label values for
/// [`CacheStatus::record_metric_for`](crate::content_cache::CacheStatus::record_metric_for).
///
/// One value per cache-routed HTTP client in the workspace. The set is closed
/// on purpose: a metric label is a cardinality commitment, so a new client adds
/// a constant here rather than inventing a string at its call site.
pub mod route_label {
    /// cbindgen:ignore
    /// The S3 plugin's cache-routed SDK client.
    pub const S3: &str = "s3";
    /// cbindgen:ignore
    /// The Azure plugin's cache-routed HTTP client.
    pub const AZURE: &str = "azure";
    /// cbindgen:ignore
    /// The GCS plugin's cache-routed HTTP client.
    pub const GCS: &str = "gcs";
    /// cbindgen:ignore
    /// The Hugging Face plugin's cache-routed HTTP client.
    pub const HUGGINGFACE: &str = "huggingface";
    /// cbindgen:ignore
    /// The generic HTTP backend's cache-routed client.
    pub const HTTP: &str = "http";
    /// cbindgen:ignore
    /// The redirect follower's cache-routed transport.
    pub const REDIRECT_FOLLOWER: &str = "redirect_follower";

    /// cbindgen:ignore
    /// Rust-only inventory of every value a `route` label may take.
    pub(crate) const ALL: [&str; 6] = [S3, AZURE, GCS, HUGGINGFACE, HTTP, REDIRECT_FOLLOWER];
}

/// cbindgen:ignore
/// Rust-only counter name used by [`CacheStatus::record_metric_for`].
const RESPONSES_TOTAL: &str = "ovstorage_content_cache_responses_total";

/// cbindgen:ignore
/// Rust-only log value for a header the response did not carry.
const ABSENT: &str = "none";

/// Content-cache response metadata extracted without an HTTP-client dependency.
///
/// Every cache-routed client reports one `debug` event per response hop from
/// this value, and every client reports the same fields, so an operator reads
/// which cache served a read the same way whichever backend made the request:
///
/// | Field                  | Value                                              |
/// |------------------------|----------------------------------------------------|
/// | message                | `<route>: content-cache response`, `<route>` one of [`route_label`] |
/// | `content_cache.status` | [`Self::status_or_none`]                           |
/// | `content_cache.via`    | [`Self::via_or_none`]                              |
/// | `content_cache.age`    | [`Self::age_or_none`]                              |
/// | `http.method`          | the request method                                 |
/// | `http.version`         | the negotiated HTTP version, `HTTP/1.1` or `HTTP/2.0` |
/// | `url`                  | the origin URL through [`RedactedUrl`](crate::RedactedUrl) |
///
/// `url` is the logical origin URL, never the cleartext form the request took
/// on the proxy hop, and never a query: on a cache-routed read the query is
/// where a SAS token or a presign signature lives. The event stays at `debug`
/// because a hit or a miss is per-call detail, and a cache in front of every
/// read would otherwise turn `info` into a request log. The counter behind
/// [`Self::record_metric_for`] is the aggregate view of the same answer.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CacheStatus {
    /// Value of `x-cache-status`, or `x-cache` when the former is absent.
    pub status: Option<String>,
    /// Value of the `via` response header.
    pub via: Option<String>,
    /// Value of the `age` response header.
    pub age: Option<String>,
}

impl CacheStatus {
    /// Extract cache status, proxy chain, and age from case-insensitive headers.
    ///
    /// `x-cache-status` takes precedence over the more general `x-cache`
    /// header regardless of iteration order.
    pub fn from_headers<'a>(headers: impl IntoIterator<Item = (&'a str, &'a str)>) -> Self {
        let mut x_cache_status = None;
        let mut x_cache = None;
        let mut via = None;
        let mut age = None;

        for (name, value) in headers {
            if name.eq_ignore_ascii_case("x-cache-status") {
                x_cache_status.get_or_insert_with(|| value.to_string());
            } else if name.eq_ignore_ascii_case("x-cache") {
                x_cache.get_or_insert_with(|| value.to_string());
            } else if name.eq_ignore_ascii_case("via") {
                via.get_or_insert_with(|| value.to_string());
            } else if name.eq_ignore_ascii_case("age") {
                age.get_or_insert_with(|| value.to_string());
            }
        }

        Self {
            status: x_cache_status.or(x_cache),
            via,
            age,
        }
    }

    /// `content_cache.status` as the per-hop event logs it: the header
    /// verbatim, or `none` when the response carried no cache status header.
    ///
    /// Verbatim rather than [`Self::label`] because the log is where an
    /// operator learns what a cache actually said (`MISS from edge-3`, or a
    /// value this code does not recognise); the bounded label is the form the
    /// counter needs.
    pub fn status_or_none(&self) -> &str {
        self.status.as_deref().unwrap_or(ABSENT)
    }

    /// `content_cache.via` as the per-hop event logs it: the `Via` header, or
    /// `none` when the cache added none (the reference nginx never does).
    pub fn via_or_none(&self) -> &str {
        self.via.as_deref().unwrap_or(ABSENT)
    }

    /// `content_cache.age` as the per-hop event logs it: the `Age` header, or
    /// `none` when the response carried none.
    pub fn age_or_none(&self) -> &str {
        self.age.as_deref().unwrap_or(ABSENT)
    }

    /// Return a bounded metric label for the cache result.
    pub fn label(&self) -> &'static str {
        let Some(status) = self.status.as_deref() else {
            return "none";
        };
        let status = status.trim_start();
        for (prefix, label) in [
            ("HIT", "hit"),
            ("MISS", "miss"),
            ("BYPASS", "bypass"),
            ("EXPIRED", "expired"),
            ("STALE", "stale"),
            ("UPDATING", "updating"),
            ("REVALIDATED", "revalidated"),
        ] {
            if status
                .get(..prefix.len())
                .is_some_and(|value| value.eq_ignore_ascii_case(prefix))
            {
                return label;
            }
        }
        "other"
    }

    /// Whether this response can establish an origin credential verdict.
    /// Any Age header, including zero, indicates a cached representation;
    /// unknown cache statuses also withhold an origin verdict.
    pub fn is_origin_verdict(&self) -> bool {
        self.age.is_none()
            && matches!(
                self.label(),
                "miss" | "bypass" | "expired" | "revalidated" | "none"
            )
    }

    /// Increment the shared content-cache response counter for one
    /// cache-routed client.
    ///
    /// Emits `ovstorage_content_cache_responses_total` with `status` set to
    /// [`Self::label`] and `route` set to one of the [`route_label`] constants
    /// (`s3`, `azure`, `gcs`, `huggingface`, `http`, `redirect_follower`).
    /// Both label sets are closed, so the series count is fixed no matter what
    /// the proxy returns. The `route` label answers the operational question a
    /// bare status count cannot: which client's reads a cache is, or is not,
    /// serving. It is required rather than defaulted: a route-less series
    /// would be a seventh shape of the same counter that no dashboard could
    /// attribute to a client.
    ///
    /// # Panics
    ///
    /// In debug builds, if `route` is not one of the [`route_label`]
    /// constants. Every caller names a constant, so the set is closed by
    /// construction; the check states that invariant for the next client
    /// rather than guarding a runtime input, and a release build records the
    /// label as given.
    pub fn record_metric_for(&self, route: &'static str) {
        debug_assert!(
            route_label::ALL.contains(&route),
            "content-cache route label `{route}` is not in the bounded set"
        );
        self.record_metric_through(crate::marshal::host(), route);
    }

    /// Count one response through the `metrics` facade, which a loaded
    /// plugin's recorder forwards to the host's metrics sink. A host whose
    /// sink cannot accept counter increments receives the count through its
    /// `counter` slot instead.
    pub(crate) fn record_metric_through(
        &self,
        host: Option<crate::marshal::HostCallbacks<'_>>,
        route: &'static str,
    ) {
        if host.is_some_and(|host| {
            !host.has_metrics_counter_sink()
                && host.counter(
                    RESPONSES_TOTAL,
                    &[("status", self.label()), ("route", route)],
                    1,
                )
        }) {
            return;
        }
        metrics::counter!(
            RESPONSES_TOTAL,
            "status" => self.label(),
            "route" => route
        )
        .increment(1);
    }
}

/// Descriptor fields understood by content-cache-aware layers and backends.
pub fn config_fields() -> Vec<ConfigField> {
    vec![
        ConfigField {
            key: URL_KEY.to_string(),
            display_name: "Content cache URL (host-owned)".to_string(),
            kind: ConfigFieldKind::Url,
            required: false,
            default: None,
            help: Some(
                "Host-owned: configure `[ovstorage.content_cache]`, not an individual connection; routes eligible origin reads through this forward proxy."
                    .to_string(),
            ),
            example: None,
            group: None,
            advanced: true,
        },
        ConfigField {
            key: TLS_VERIFY_KEY.to_string(),
            display_name: "Verify content cache TLS (host-owned)".to_string(),
            kind: ConfigFieldKind::Bool,
            required: false,
            default: None,
            help: Some(
                "Host-owned: configure `[ovstorage.content_cache]`, not an individual connection; controls TLS verification for the proxy hop."
                    .to_string(),
            ),
            example: None,
            group: None,
            advanced: true,
        },
    ]
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};

    use metrics::atomics::AtomicU64;
    use metrics::{
        Counter, Gauge, Histogram, Key, KeyName, Metadata, Recorder, SharedString, Unit,
    };

    use super::*;

    fn assert_invalid(result: Result<ContentCache>) {
        assert_eq!(result.unwrap_err().code(), ErrorCode::InvalidArgument);
    }

    /// Records every counter registration made while installed as the
    /// thread-local recorder and sums every increment into one cell.
    #[derive(Default)]
    struct CapturingRecorder {
        keys: Mutex<Vec<Key>>,
        count: Arc<AtomicU64>,
    }

    impl Recorder for CapturingRecorder {
        fn describe_counter(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn describe_gauge(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn describe_histogram(&self, _: KeyName, _: Option<Unit>, _: SharedString) {}

        fn register_counter(&self, key: &Key, _: &Metadata<'_>) -> Counter {
            self.keys.lock().unwrap().push(key.clone());
            Counter::from_arc(Arc::clone(&self.count))
        }

        fn register_gauge(&self, _: &Key, _: &Metadata<'_>) -> Gauge {
            Gauge::noop()
        }

        fn register_histogram(&self, _: &Key, _: &Metadata<'_>) -> Histogram {
            Histogram::noop()
        }
    }

    fn recorded_labels(key: &Key) -> Vec<(&str, &str)> {
        let mut labels: Vec<_> = key
            .labels()
            .map(|label| (label.key(), label.value()))
            .collect();
        labels.sort_unstable();
        labels
    }

    #[test]
    fn parse_accepts_http_and_https_proxy_urls() {
        let http = ContentCache::parse("http://cache.example:8080/path", true).unwrap();
        assert_eq!(http.proxy.as_str(), "http://cache.example:8080/path");
        assert!(http.tls_verify);

        let https = ContentCache::parse("https://cache.example/", false).unwrap();
        assert_eq!(https.proxy.as_str(), "https://cache.example/");
        assert!(!https.tls_verify);

        let at_in_path = ContentCache::parse("https://cache.example/tenant@v1", true).unwrap();
        assert_eq!(at_in_path.proxy.path(), "/tenant@v1");
    }

    #[test]
    fn parse_rejects_invalid_proxy_urls() {
        for url in [
            "not a URL",
            "file:///tmp/cache",
            "http://",
            "https://user@cache.example/",
            "https://@cache.example/",
            "https://cache.example/?mode=proxy",
            "https://cache.example/#fragment",
        ] {
            assert_invalid(ContentCache::parse(url, true));
        }
    }

    #[test]
    fn from_config_reads_typed_values_and_defaults_tls_verification() {
        let mut config = HashMap::from([(
            URL_KEY.to_string(),
            ConfigValue::String("https://cache.example:8443/".to_string()),
        )]);
        let parsed = ContentCache::from_config(&config).unwrap().unwrap();
        assert!(parsed.tls_verify);

        config.insert(TLS_VERIFY_KEY.to_string(), ConfigValue::Bool(false));
        let parsed = ContentCache::from_config(&config).unwrap().unwrap();
        assert!(!parsed.tls_verify);

        assert_eq!(ContentCache::from_config(&HashMap::new()).unwrap(), None);
    }

    #[test]
    fn from_config_rejects_missing_companion_and_wrong_types() {
        let tls_only = HashMap::from([(TLS_VERIFY_KEY.to_string(), ConfigValue::Bool(true))]);
        assert_eq!(
            ContentCache::from_config(&tls_only).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );

        let wrong_url = HashMap::from([(URL_KEY.to_string(), ConfigValue::Bool(true))]);
        assert_eq!(
            ContentCache::from_config(&wrong_url).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );

        let wrong_tls = HashMap::from([
            (
                URL_KEY.to_string(),
                ConfigValue::String("http://cache.example/".to_string()),
            ),
            (
                TLS_VERIFY_KEY.to_string(),
                ConfigValue::String("false".to_string()),
            ),
        ]);
        assert_eq!(
            ContentCache::from_config(&wrong_tls).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn transmit_url_only_flips_https_scheme() {
        let https = Url::parse("https://origin.example:8443/a/b?x=1").unwrap();
        assert_eq!(
            transmit_url(&https).unwrap().as_str(),
            "http://origin.example:8443/a/b?x=1"
        );

        for unchanged in [
            Url::parse("http://origin.example:8080/a?x=1").unwrap(),
            Url::parse("file:///tmp/object.usd").unwrap(),
        ] {
            assert_eq!(transmit_url(&unchanged).unwrap(), unchanged);
        }
    }

    #[test]
    fn transmit_url_rejects_authority_normalization() {
        let origin = Url::parse("https://origin.example:80/object?sig=kept").unwrap();
        assert_eq!(
            transmit_url(&origin).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(origin.as_str(), "https://origin.example:80/object?sig=kept");
    }

    #[test]
    fn presign_window_is_per_request_without_a_cache() {
        let now = UNIX_EPOCH + Duration::from_secs(1_000_123);
        let ttl = Duration::from_secs(300);
        let window = presign_window(None, now, ttl);
        assert_eq!(window.start, now);
        assert_eq!(window.expires_in, ttl);
        assert_eq!(window.expires_at(), now + ttl);
    }

    #[test]
    fn presign_window_aligns_to_ttl_epochs_with_a_cache() {
        let cache = ContentCache::parse("http://cache.example:8080", true).unwrap();
        let ttl = Duration::from_secs(300);

        // 1_000_123 s falls in the epoch [999_900, 1_000_200).
        let now = UNIX_EPOCH + Duration::from_secs(1_000_123);
        let window = presign_window(Some(&cache), now, ttl);
        assert_eq!(window.start, UNIX_EPOCH + Duration::from_secs(999_900));
        assert_eq!(window.expires_in, Duration::from_secs(600));
        assert_eq!(
            window.expires_at(),
            UNIX_EPOCH + Duration::from_secs(1_000_500)
        );
        // Valid for at least one ttl and at most two.
        assert!(window.expires_at() >= now + ttl);
        assert!(window.expires_at() <= now + ttl * 2);

        // Every instant inside the epoch yields the identical window, so every
        // client mints the identical URL.
        for offset in [999_900, 1_000_000, 1_000_199] {
            assert_eq!(
                presign_window(Some(&cache), UNIX_EPOCH + Duration::from_secs(offset), ttl),
                window,
                "offset {offset}"
            );
        }
        // The first instant of the next epoch rolls the window forward.
        let next = presign_window(
            Some(&cache),
            UNIX_EPOCH + Duration::from_secs(1_000_200),
            ttl,
        );
        assert_eq!(next.start, UNIX_EPOCH + Duration::from_secs(1_000_200));
        assert_ne!(next, window);
    }

    #[test]
    fn presign_window_floors_sub_second_instants_to_the_epoch_start() {
        let cache = ContentCache::parse("http://cache.example:8080", true).unwrap();
        let ttl = Duration::from_secs(300);
        let last_instant = UNIX_EPOCH + Duration::from_millis(1_000_199_999);
        let window = presign_window(Some(&cache), last_instant, ttl);
        assert_eq!(window.start, UNIX_EPOCH + Duration::from_secs(999_900));
        assert_eq!(window.expires_in, Duration::from_secs(600));
    }

    #[test]
    fn presign_window_falls_back_to_per_request_for_degenerate_inputs() {
        let cache = ContentCache::parse("http://cache.example:8080", true).unwrap();
        let now = UNIX_EPOCH + Duration::from_secs(1_000_123);

        let zero_ttl = presign_window(Some(&cache), now, Duration::ZERO);
        assert_eq!(zero_ttl.start, now);
        assert_eq!(zero_ttl.expires_in, Duration::ZERO);

        let before_epoch = UNIX_EPOCH - Duration::from_secs(1);
        let pre_epoch = presign_window(Some(&cache), before_epoch, Duration::from_secs(300));
        assert_eq!(pre_epoch.start, before_epoch);
        assert_eq!(pre_epoch.expires_in, Duration::from_secs(300));
    }

    #[test]
    fn nginx_header_name_rule_accepts_alphanumerics_dash_and_underscore() {
        assert!(header_name_survives_proxy("If-Match"));
        assert!(header_name_survives_proxy("x-amz-meta-123"));
        // `underscores_in_headers on` in the reference UCC nginx.conf.
        assert!(header_name_survives_proxy("x_ms_foo"));
        assert!(header_name_survives_proxy("x-ms-meta-snake_case"));
        assert!(!header_name_survives_proxy(""));
        // nginx's default `ignore_invalid_headers on` drops these silently.
        assert!(!header_name_survives_proxy("x-amz-meta-a.b"));
        assert!(!header_name_survives_proxy("x-amz-meta a"));
        assert!(!header_name_survives_proxy("x-amz-meta:a"));
        assert!(!header_name_survives_proxy("x-amz-meta\ta"));
        assert!(!header_name_survives_proxy("x-amz-meta~a"));
        assert!(!header_name_survives_proxy("café"));
    }

    #[test]
    fn request_class_policy_is_explicit_for_each_class() {
        assert_eq!(RequestClass::Data.route(), Route::ContentCache);
        assert_eq!(RequestClass::Data.cache_control(), None);
        assert_eq!(RequestClass::Metadata.route(), Route::ContentCache);
        assert_eq!(
            RequestClass::Metadata.cache_control(),
            Some("no-cache, no-store")
        );
        assert_eq!(RequestClass::Write.route(), Route::Direct);
        assert_eq!(RequestClass::Write.cache_control(), None);
        assert_eq!(RequestClass::ControlPlane.route(), Route::Direct);
        assert_eq!(RequestClass::ControlPlane.cache_control(), None);
    }

    #[test]
    fn header_authorized_payloads_go_direct_while_metadata_stays_on_the_cache() {
        for class in [
            RequestClass::Data,
            RequestClass::Metadata,
            RequestClass::Write,
            RequestClass::ControlPlane,
        ] {
            assert_eq!(class.route_for(false), class.route(), "{class:?}");
        }
        // A payload keyed without its credential can never be cached, so it
        // never meets the proxy hop.
        assert_eq!(RequestClass::Data.route_for(true), Route::Direct);
        // Metadata keeps the cache route and its no-store policy.
        assert_eq!(RequestClass::Metadata.route_for(true), Route::ContentCache);
        assert_eq!(
            RequestClass::Metadata.cache_control(),
            Some("no-cache, no-store")
        );
        // The direct routes stay direct whatever the request carries.
        assert_eq!(RequestClass::Write.route_for(true), Route::Direct);
        assert_eq!(RequestClass::ControlPlane.route_for(true), Route::Direct);
    }

    #[test]
    fn only_an_https_origin_takes_the_cache_route() {
        let https = Url::parse("https://origin.example/object").unwrap();
        let http = Url::parse("http://origin.example/object").unwrap();
        for class in [
            RequestClass::Data,
            RequestClass::Metadata,
            RequestClass::Write,
            RequestClass::ControlPlane,
        ] {
            for header_authorized in [false, true] {
                assert_eq!(
                    class.route_to(&https, header_authorized),
                    class.route_for(header_authorized),
                    "{class:?}"
                );
                // No cache can tell a plain-http origin from a rewritten
                // https one, so it never takes the cache route.
                assert_eq!(
                    class.route_to(&http, header_authorized),
                    Route::Direct,
                    "{class:?}"
                );
            }
        }
    }

    #[test]
    fn cache_status_extracts_headers_case_insensitively_with_specific_precedence() {
        let status = CacheStatus::from_headers([
            ("X-Cache", "Miss from edge"),
            ("vIa", "1.1 cache.example"),
            ("AGE", "42"),
            ("x-CACHE-status", "HIT"),
        ]);
        assert_eq!(status.status.as_deref(), Some("HIT"));
        assert_eq!(status.via.as_deref(), Some("1.1 cache.example"));
        assert_eq!(status.age.as_deref(), Some("42"));
    }

    #[test]
    fn age_headers_withhold_origin_verdicts_even_without_a_status_header() {
        for status in [None, Some("MISS"), Some("HIT"), Some("BYPASS")] {
            for age in ["0", "12", "unknown"] {
                let cached = CacheStatus {
                    status: status.map(str::to_string),
                    age: Some(age.into()),
                    ..CacheStatus::default()
                };
                assert!(!cached.is_origin_verdict());
            }
        }
        assert!(CacheStatus::default().is_origin_verdict());
    }

    #[test]
    fn cache_status_maps_known_prefixes_to_bounded_labels() {
        for (value, expected) in [
            ("HIT", "hit"),
            ("miss from cache", "miss"),
            ("ByPass", "bypass"),
            ("EXPIRED: stale entry", "expired"),
            ("stale", "stale"),
            ("UPDATING", "updating"),
            ("revalidated by origin", "revalidated"),
            ("UNKNOWN", "other"),
            ("", "other"),
        ] {
            let status = CacheStatus {
                status: Some(value.to_string()),
                ..CacheStatus::default()
            };
            assert_eq!(status.label(), expected, "{value}");
        }
        assert_eq!(CacheStatus::default().label(), "none");
    }

    #[test]
    fn record_metric_for_emits_bounded_status_and_route_labels() {
        let recorder = CapturingRecorder::default();
        let hit = CacheStatus {
            status: Some("HIT".to_string()),
            ..CacheStatus::default()
        };
        metrics::with_local_recorder(&recorder, || {
            hit.record_metric_for(route_label::S3);
            CacheStatus::default().record_metric_for(route_label::REDIRECT_FOLLOWER);
        });

        assert_eq!(recorder.count.load(Ordering::SeqCst), 2);
        let keys = recorder.keys.lock().unwrap();
        assert_eq!(keys.len(), 2);
        for key in keys.iter() {
            assert_eq!(key.name(), RESPONSES_TOTAL);
        }
        assert_eq!(
            recorded_labels(&keys[0]),
            [("route", "s3"), ("status", "hit")]
        );
        assert_eq!(
            recorded_labels(&keys[1]),
            [("route", "redirect_follower"), ("status", "none")]
        );
    }

    #[test]
    fn per_hop_event_values_are_verbatim_headers_or_none() {
        let absent = CacheStatus::default();
        assert_eq!(absent.status_or_none(), "none");
        assert_eq!(absent.via_or_none(), "none");
        assert_eq!(absent.age_or_none(), "none");

        let present = CacheStatus::from_headers([
            ("X-Cache-Status", "MISS from edge-3"),
            ("Via", "1.1 cache.example"),
            ("Age", "0"),
        ]);
        // The event keeps what the cache said; only the counter bounds it.
        assert_eq!(present.status_or_none(), "MISS from edge-3");
        assert_eq!(present.label(), "miss");
        assert_eq!(present.via_or_none(), "1.1 cache.example");
        assert_eq!(present.age_or_none(), "0");
    }

    #[test]
    fn route_labels_are_the_documented_closed_set() {
        assert_eq!(
            route_label::ALL,
            [
                "s3",
                "azure",
                "gcs",
                "huggingface",
                "http",
                "redirect_follower"
            ]
        );
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "not in the bounded set")]
    fn record_metric_for_rejects_routes_outside_the_bounded_set() {
        CacheStatus::default().record_metric_for("hf");
    }

    #[test]
    fn connect_timeout_constants_agree() {
        assert_eq!(CONNECT_TIMEOUT, Duration::from_millis(CONNECT_TIMEOUT_MS));
        assert_eq!(CONNECT_TIMEOUT_MS, 5_000);
    }

    #[test]
    fn connect_timeout_is_the_product_budget_unless_a_loopback_test_raises_it() {
        let raise = |millis: i64| {
            HashMap::from([(
                TEST_CONNECT_TIMEOUT_KEY.to_string(),
                ConfigValue::Int(millis),
            )])
        };
        let loopback = ContentCache::parse("http://127.0.0.1:3128", true).unwrap();
        let localhost = ContentCache::parse("https://localhost:3128", true).unwrap();
        let remote = ContentCache::parse("http://cache.example.com:3128", true).unwrap();

        assert_eq!(
            connect_timeout_from_config(&HashMap::new(), Some(&remote)).unwrap(),
            CONNECT_TIMEOUT
        );
        assert_eq!(
            connect_timeout_from_config(&raise(60_000), Some(&loopback)).unwrap(),
            Duration::from_secs(60)
        );
        assert_eq!(
            connect_timeout_from_config(&raise(60_000), Some(&localhost)).unwrap(),
            Duration::from_secs(60)
        );
        for (config, cache) in [
            (raise(60_000), Some(&remote)),
            (raise(60_000), None),
            (raise(0), Some(&loopback)),
        ] {
            assert_eq!(
                connect_timeout_from_config(&config, cache)
                    .unwrap_err()
                    .code(),
                ErrorCode::InvalidArgument
            );
        }
    }

    #[test]
    fn config_fields_describe_optional_advanced_host_settings() {
        let fields = config_fields();
        assert_eq!(fields.len(), 2);
        assert_eq!(fields[0].key, URL_KEY);
        assert_eq!(fields[0].kind, ConfigFieldKind::Url);
        assert_eq!(fields[1].key, TLS_VERIFY_KEY);
        assert_eq!(fields[1].kind, ConfigFieldKind::Bool);
        for field in fields {
            assert!(!field.required);
            assert!(field.advanced);
            assert!(
                field
                    .help
                    .as_deref()
                    .is_some_and(|help| help.contains("[ovstorage.content_cache]"))
            );
        }
    }
}
