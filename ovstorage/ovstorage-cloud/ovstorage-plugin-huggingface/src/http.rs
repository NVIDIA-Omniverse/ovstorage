// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! HTTP plumbing: client construction, the `User-Agent`, and the request seams
//! every [`HfBackend`] call funnels through so status mapping and redaction
//! cannot be bypassed.

use std::time::Duration;

use ovstorage_plugin::*;

use crate::backend::HfBackend;
use crate::config::{HfConnectionConfig, url_host_is_loopback};
use crate::content_cache;
use crate::errors::{map_bucket_status, map_reqwest_error};

pub(crate) const HTTP_USER_AGENT: &str =
    concat!("ovstorage-plugin-huggingface/", env!("CARGO_PKG_VERSION"));
/// Per-request deadline on JSON API calls. Streamed `resolve` bodies and LFS
/// uploads carry no total deadline — it would kill long transfers;
/// cancellation and the host's own deadlines bound those.
pub(crate) const API_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Deadline on a `commit` POST. The Hub budgets a minute for a commit, so the
/// client waits past that budget rather than giving up on a commit the Hub
/// is still applying; a timeout here is a lost answer, not a refused commit.
pub(crate) const COMMIT_REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

/// How a mutating request ended, told apart by whether its body can have
/// reached the Hub. A retry wrapper replays a write it sees fail; a commit
/// whose answer was merely lost would land twice, so the sender reports the
/// two failures differently and the commit engine reconciles the lost one.
pub(crate) enum MutationSend {
    /// The Hub answered; the status is still to be read.
    Answered(reqwest::Response),
    /// No connection was made, so nothing was sent and nothing can have
    /// landed; safe to surface as the transport error it is.
    NotSent(Error),
    /// The request left and no answer came back: a timeout, a reset, a
    /// dropped connection. The Hub may or may not have applied it.
    Lost(Error),
}

impl HfBackend {
    /// Attach the live bearer, marked sensitive so it never renders in logs.
    /// The flag says whether one was attached: an anonymous connection has
    /// none, and the promotion bookkeeping judges an answer by this flag.
    pub(crate) fn apply_bearer(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<(reqwest::RequestBuilder, bool)> {
        let guard = self.live_token.read();
        let Some(token) = guard.as_ref() else {
            return Ok((request, false));
        };
        Ok((
            request.header(reqwest::header::AUTHORIZATION, bearer_header(token)?),
            true,
        ))
    }

    /// Send one JSON-API request (bearer + per-request deadline attached) on
    /// the route its method selects — see [`content_cache::api_request_class`].
    pub(crate) async fn send_api(
        &self,
        request: reqwest::RequestBuilder,
    ) -> Result<reqwest::Response> {
        let (request, bearer_attached) = self.apply_bearer(request)?;
        let request = request
            .timeout(API_REQUEST_TIMEOUT)
            .build()
            .map_err(|error| {
                Error::new(
                    ErrorCode::Internal,
                    format!(
                        "Hugging Face API request could not be built: {}",
                        error.without_url()
                    ),
                )
            })?;
        let class = content_cache::api_request_class(request.method());
        self.execute(request, class, bearer_attached).await
    }

    /// Send one mutating API request (`preupload`, the LFS batch, `commit`):
    /// the bearer when the URL is on the connection's endpoint, `timeout` as
    /// its deadline, and always the direct route — see
    /// [`content_cache::mutation_request_class`]. The outcome says whether the
    /// body can have reached the Hub.
    pub(crate) async fn send_mutation(
        &self,
        request: reqwest::RequestBuilder,
        timeout: Duration,
    ) -> MutationSend {
        self.send_write(request, Some(timeout)).await
    }

    /// Send one LFS upload-side request (a whole-object or part `PUT`, the
    /// multipart completion, the verify) with no total deadline: an upload
    /// takes as long as its bytes take, and cancellation and the host's own
    /// deadlines bound it. The bearer travels only when the URL is on the
    /// connection's endpoint, so a store the batch answer named off-origin
    /// never sees it; the route is always direct.
    pub(crate) async fn send_upload(&self, request: reqwest::RequestBuilder) -> MutationSend {
        self.send_write(request, None).await
    }

    /// The one write-side sender: `timeout` as the deadline when there is
    /// one, the bearer only on the connection's own origin, the direct
    /// client, and the outcome told apart by whether the body can have
    /// arrived.
    async fn send_write(
        &self,
        request: reqwest::RequestBuilder,
        timeout: Option<Duration>,
    ) -> MutationSend {
        let request = match timeout {
            Some(timeout) => request.timeout(timeout),
            None => request,
        };
        let built = match request.build() {
            Ok(built) => built,
            Err(error) => {
                return MutationSend::NotSent(Error::new(
                    ErrorCode::Internal,
                    format!(
                        "Hugging Face mutation request could not be built: {}",
                        error.without_url()
                    ),
                ));
            }
        };
        let endpoint_origin = match Url::parse(&self.config.endpoint) {
            Ok(origin) => origin,
            Err(_) => {
                return MutationSend::NotSent(Error::new(
                    ErrorCode::Internal,
                    "huggingface endpoint is not an absolute URL",
                ));
            }
        };
        let mut built = built;
        let mut bearer_attached = false;
        if is_same_origin(built.url(), &endpoint_origin) {
            let guard = self.live_token.read();
            if let Some(token) = guard.as_ref() {
                let header = match bearer_header(token) {
                    Ok(header) => header,
                    Err(error) => return MutationSend::NotSent(error),
                };
                built
                    .headers_mut()
                    .insert(reqwest::header::AUTHORIZATION, header);
                bearer_attached = true;
            }
        }
        debug_assert_eq!(
            content_cache::mutation_request_class().route_to(built.url(), false),
            ovstorage_plugin::content_cache::Route::Direct
        );
        match self.direct.execute(built).await {
            Ok(response) => {
                self.note_answer(bearer_attached, response.status().as_u16());
                MutationSend::Answered(response)
            }
            // A connect failure happens before any byte of the request is
            // written; every other transport failure may follow a request
            // the Hub received in full.
            Err(error) if error.is_connect() => MutationSend::NotSent(map_reqwest_error(error)),
            Err(error) => MutationSend::Lost(map_reqwest_error(error)),
        }
    }

    /// Execute a built request on the route `class` selects for its URL.
    /// Without a content cache every request goes straight to the origin.
    /// With one, cache-routed requests are rewritten for transmit and have
    /// their cache verdict logged; direct ones, a plain-`http` endpoint's
    /// included, use the client the cache never sees. `bearer_attached` is
    /// whether the plugin put its bearer on the request, which is what the
    /// answer is judged by for promotion; an `Authorization` header from any
    /// other source counts for nothing.
    pub(crate) async fn execute(
        &self,
        request: reqwest::Request,
        class: ovstorage_plugin::content_cache::RequestClass,
        bearer_attached: bool,
    ) -> Result<reqwest::Response> {
        let cache = match self.cache.as_ref() {
            Some(cache)
                if class.route_to(request.url(), false)
                    == ovstorage_plugin::content_cache::Route::ContentCache =>
            {
                cache
            }
            _ => {
                let response = self
                    .direct
                    .execute(request)
                    .await
                    .map_err(map_reqwest_error)?;
                self.note_answer(bearer_attached, response.status().as_u16());
                return Ok(response);
            }
        };
        // The logical request, taken before the cache client rewrites it for
        // the proxy hop: what the response event names.
        let method = request.method().clone();
        let origin = request.url().clone();
        let response = cache
            .send(request, class)
            .await?
            .map_err(map_reqwest_error)?;
        self.log_content_cache_status(&response, &method, &origin);
        self.note_answer(bearer_attached, response.status().as_u16());
        Ok(response)
    }

    /// Record what the Hub said to a request in the shared promotion
    /// bookkeeping; see [`crate::promotion::note_answer`], the one place the
    /// plugin judges a response for promotion.
    fn note_answer(&self, bearer_attached: bool, status: u16) {
        crate::promotion::note_answer(&self.refusals, bearer_attached, status);
    }

    /// The connection's refusal epoch now; a witness snapshots it before its
    /// operation and requires it unchanged after.
    pub(crate) fn refusal_epoch(&self) -> u64 {
        self.refusals.get()
    }

    /// Log and count what the content cache said about one hop. `origin` is
    /// the URL the hop was addressed to before the transmit rewrite, still
    /// carrying any signed query, so the event names the origin through
    /// [`RedactedUrl`] and never the transmit form.
    fn log_content_cache_status(
        &self,
        response: &reqwest::Response,
        method: &reqwest::Method,
        origin: &reqwest::Url,
    ) {
        if self.cache.is_none() {
            return;
        }
        let cache_status = ovstorage_plugin::content_cache::CacheStatus::from_headers(
            response.headers().iter().filter_map(|(name, value)| {
                value.to_str().ok().map(|value| (name.as_str(), value))
            }),
        );
        tracing::debug!(
            plugin = "huggingface",
            content_cache.status = %cache_status.status_or_none(),
            content_cache.via = %cache_status.via_or_none(),
            content_cache.age = %cache_status.age_or_none(),
            http.method = %method,
            http.version = ?response.version(),
            url = %RedactedUrl(origin),
            "huggingface: content-cache response"
        );
        cache_status.record_metric_for(ovstorage_plugin::content_cache::route_label::HUGGINGFACE);
    }

    pub(crate) fn map_response(
        &self,
        status: u16,
        headers: Option<&reqwest::header::HeaderMap>,
    ) -> Error {
        map_bucket_status(
            status,
            headers,
            self.is_anonymous(),
            self.config.repo_type.is_bucket(),
        )
    }

    pub(crate) async fn ensure_success(
        &self,
        response: reqwest::Response,
    ) -> Result<reqwest::Response> {
        let status = response.status();
        if status.is_success() {
            return Ok(response);
        }
        Err(self.map_response(status.as_u16(), Some(response.headers())))
    }

    pub(crate) async fn decode_json<T: for<'de> serde::Deserialize<'de>>(
        &self,
        response: reqwest::Response,
    ) -> Result<T> {
        let response = self.ensure_success(response).await?;
        let body = response.text().await.map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!(
                    "Hugging Face response body read failed: {}",
                    err.without_url()
                ),
            )
        })?;
        parse_json(&body)
    }
}

/// `body` parsed as the JSON shape `T`. A body of any other shape is
/// `Internal`, and the message reports only the classification, position
/// and length of the mismatch.
pub(crate) fn parse_json<T: for<'de> serde::Deserialize<'de>>(body: &str) -> Result<T> {
    serde_json::from_str(body).map_err(|err| {
        // Only the classification, position, and length are reported —
        // serde's `Display` renders offending values verbatim, which
        // would echo provider text into the message.
        Error::new(
            ErrorCode::Internal,
            format!(
                "Hugging Face response was not the expected JSON shape \
                 ({:?} at line {} column {}; body length {})",
                err.classify(),
                err.line(),
                err.column(),
                body.len()
            ),
        )
    })
}

/// The `Authorization` value for `token`, marked sensitive so it never
/// renders in logs.
pub(crate) fn bearer_header(token: &SecretBytes) -> Result<reqwest::header::HeaderValue> {
    let text = std::str::from_utf8(token.as_bytes()).map_err(|_| {
        Error::new(
            ErrorCode::Internal,
            "huggingface live token is not valid UTF-8",
        )
    })?;
    let mut value =
        reqwest::header::HeaderValue::from_str(&format!("Bearer {text}")).map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "huggingface live token cannot be carried in a header",
            )
        })?;
    value.set_sensitive(true);
    Ok(value)
}

/// Whether `url` sits on `origin`: same scheme, host and effective port. The
/// bearer travels only to the connection's own endpoint.
pub(crate) fn is_same_origin(url: &Url, origin: &Url) -> bool {
    url.scheme() == origin.scheme()
        && url.host_str() == origin.host_str()
        && url.port_or_known_default() == origin.port_or_known_default()
}

/// The `User-Agent` this plugin sends. A stack-wide product identity (when a
/// host declared one) leads the plugin's own token, so the Hub's logs and
/// access policies see the product ahead of the library that carried it.
pub(crate) fn user_agent(product_token: Option<&str>) -> std::borrow::Cow<'static, str> {
    match product_token {
        Some(product) => format!("{product} {HTTP_USER_AGENT}").into(),
        None => HTTP_USER_AGENT.into(),
    }
}

/// Manual redirects everywhere — on `resolve` the 302 IS the product, and on
/// API endpoints a hop would strip the bearer silently.
fn http_client_builder(product_token: Option<&str>) -> reqwest::ClientBuilder {
    ovstorage_http::client_builder()
        .user_agent(user_agent(product_token).into_owned())
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(30))
}

/// Build a direct client with manual redirects everywhere.
///
/// `bypass_proxy` disables the ambient proxy. It is set for a cleartext
/// loopback endpoint (the test seam), where `reqwest` would otherwise send the
/// request — bearer and all — to `HTTP_PROXY` in absolute form, leaking the
/// credential off-loopback. The production `https://huggingface.co` endpoint
/// keeps ambient proxy support (a corporate proxy CONNECT-tunnels it, so the
/// bearer stays inside TLS). An explicit content cache takes precedence over
/// ambient-proxy bypass; [`build_http_clients`] pairs its client with the
/// direct one the credential driver and direct-routed requests use.
pub(crate) fn build_http_client(
    bypass_proxy: bool,
    product_token: Option<&str>,
) -> Result<reqwest::Client> {
    build_http_client_resolving(
        bypass_proxy,
        product_token,
        ovstorage_plugin::metadata_resolver::MetadataRefusingResolver::system(),
    )
}

/// [`build_http_client`] with the resolver given, so a test can make a name
/// resolve where the system resolver would not send it.
///
/// The direct client follows a `resolve` redirect to whatever host its
/// `Location` names, cleartext `http` included. The literal-host check
/// refuses an instance-metadata endpoint as written; this resolver refuses a
/// name that resolves to one, before the connector dials it.
pub(crate) fn build_http_client_resolving(
    bypass_proxy: bool,
    product_token: Option<&str>,
    resolver: ovstorage_plugin::metadata_resolver::MetadataRefusingResolver,
) -> Result<reqwest::Client> {
    let mut builder = http_client_builder(product_token)
        .http1_only()
        .dns_resolver(std::sync::Arc::new(resolver));
    if bypass_proxy {
        builder = builder.no_proxy();
    }
    builder.build().map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!("failed to build Hugging Face HTTP client: {err}"),
        )
    })
}

/// The clients one connection needs. `direct` never sees the content cache:
/// it builds every request and carries credential verification, every request
/// whose class routes `Direct`, and, without a cache, every request. `cache`
/// is the storage-origin route through the content cache when one is
/// configured.
pub(crate) struct HfHttpClients {
    pub(crate) direct: reqwest::Client,
    pub(crate) cache: Option<content_cache::CacheClient>,
}

/// Build the connection's clients from its parsed configuration.
pub(crate) fn build_http_clients(config: &HfConnectionConfig) -> Result<HfHttpClients> {
    let bypass_proxy = endpoint_is_cleartext_loopback(&config.endpoint);
    let product_token = config.product_token.as_deref();
    let direct = build_http_client(bypass_proxy, product_token)?;
    // The cache client replaces the direct client's 30 s connect bound with
    // the shared proxy-hop bound: the cache is one local address, not the Hub.
    let cache = config
        .content_cache
        .as_ref()
        .map(|cache| content_cache::CacheClient::new(http_client_builder(product_token), cache))
        .transpose()?;
    Ok(HfHttpClients { direct, cache })
}

/// Whether an endpoint is a cleartext (`http`) loopback host — the hermetic
/// test seam, where the ambient proxy must be bypassed so a bearer never
/// travels to a proxy in absolute cleartext form.
pub(crate) fn endpoint_is_cleartext_loopback(endpoint: &str) -> bool {
    Url::parse(endpoint)
        .ok()
        .filter(|url| url.scheme() == "http")
        .is_some_and(|url| url_host_is_loopback(&url))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The direct client follows a `resolve` redirect wherever its
    /// `Location` points. A name that resolves to an instance-metadata
    /// address is refused by its resolver before any connection, and the
    /// refusal is final.
    #[tokio::test]
    async fn a_name_that_resolves_to_an_instance_metadata_address_is_refused() {
        let resolver =
            ovstorage_plugin::metadata_resolver::MetadataRefusingResolver::from_table(vec![(
                "metadata.attacker.test",
                "169.254.169.254:80".parse().unwrap(),
            )]);
        let client = build_http_client_resolving(true, None, resolver).expect("client builds");
        let error = client
            .get("http://metadata.attacker.test/latest/meta-data/iam/security-credentials/")
            .send()
            .await
            .expect_err("the name must be refused");
        let mapped = map_reqwest_error(error);
        assert_eq!(mapped.code(), ErrorCode::PermissionDenied, "{mapped:?}");
        assert!(
            mapped.message().contains("metadata.attacker.test")
                && !mapped.message().contains("security-credentials"),
            "{}",
            mapped.message()
        );
    }

    #[test]
    fn cleartext_loopback_endpoints_bypass_the_proxy() {
        assert!(endpoint_is_cleartext_loopback("http://127.0.0.1:8080"));
        assert!(endpoint_is_cleartext_loopback("http://[::1]:8080"));
        // Not bypassed: the real https endpoint, or cleartext to a real host.
        assert!(!endpoint_is_cleartext_loopback("https://huggingface.co"));
        assert!(!endpoint_is_cleartext_loopback("http://huggingface.co"));
    }
}
