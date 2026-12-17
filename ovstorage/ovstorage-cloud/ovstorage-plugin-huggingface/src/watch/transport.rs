// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The two requests a bucket watch sends, and how their answers are judged.
//!
//! The events `GET` is a response that stays open for as long as the Hub
//! keeps the stream, so it carries no whole-request deadline; the producer
//! times the head, the wait for `ready` and the idle gap itself. Both
//! requests always go direct: a stream that stays open for twenty minutes
//! cannot pass a hop that buffers or idles out, and the bucket lookup must
//! be the Hub's own answer. An events request is sent only under the
//! connection's token.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use futures::StreamExt;
use futures::stream::BoxStream;
use ovstorage_plugin::*;
use parking_lot::RwLock;
use reqwest::StatusCode;
use reqwest::header::HeaderMap;

use super::RETRY_AFTER_CAP;
use super::follower::Resume;
use super::persist::Stuck;
use crate::config::HfConnectionConfig;
use crate::errors::{map_bucket_status, map_reqwest_error, map_status, retry_after};
use crate::http::{API_REQUEST_TIMEOUT, bearer_header};
use crate::promotion::RefusalEpoch;
use crate::{api, promotion};

/// Why an open did not produce a stream.
#[derive(Debug)]
pub(crate) enum OpenError {
    /// The watches end with this error: a `401` under the current token, a
    /// `403`, a `400` to a request that named no resume point.
    Terminal(Error),
    /// An answer that is retried like an outage until it has persisted.
    /// `error` is what a first open answers before that.
    Stuck { class: Stuck, error: Error },
    /// A failure worth another attempt: a transport error, a `5xx`, a `408`,
    /// a `429` or a `503`. `after` is the delay the Hub asked for.
    Retry {
        error: Error,
        after: Option<Duration>,
    },
    /// The Hub answered a cursor request with `400`.
    ResumeRefused(Error),
    /// A `401` to a request whose token is no longer the connection's.
    StaleBearer,
    /// The events route answered `404` or `410`. The bucket lookup tells a
    /// missing bucket from a route the Hub is not serving.
    RouteMissing,
}

/// The token an open request carried, kept so the producer can tell when
/// the connection's token is no longer the one the stream was opened under.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct BearerMark(Option<SecretBytes>);

impl BearerMark {
    pub(crate) fn new(token: Option<SecretBytes>) -> Self {
        Self(token)
    }

    fn attached(&self) -> bool {
        self.0.is_some()
    }
}

/// How the token a request carried stands when its answer is judged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BearerVerdict {
    /// The request carried none.
    Absent,
    /// The request carried the connection's current token.
    Current,
    /// The connection's token changed after the request was built.
    Stale,
}

/// An open events stream, returned when its response head has arrived.
pub(crate) struct Opened {
    pub(crate) body: BoxStream<'static, Result<bytes::Bytes>>,
    pub(crate) bearer: BearerMark,
}

#[async_trait]
pub(crate) trait EventsTransport: Send + Sync + 'static {
    /// Whether the bucket itself answers; asked only after the events route
    /// answered `404` or `410`. `Ok` means the bucket exists.
    async fn bucket_answers(&self) -> std::result::Result<(), OpenError>;
    /// Open the events stream from `resume`. Returns at the response head.
    async fn open(&self, resume: &Resume) -> std::result::Result<Opened, OpenError>;
    /// Whether the connection's token is still the one `mark` records.
    fn bearer_is_current(&self, mark: &BearerMark) -> bool;
    fn address_root(&self) -> &Url;
}

/// The transport over the connection's direct client.
pub(crate) struct HubEvents {
    config: HfConnectionConfig,
    direct: reqwest::Client,
    live_token: Arc<RwLock<Option<SecretBytes>>>,
    refusals: RefusalEpoch,
}

impl HubEvents {
    pub(crate) fn new(
        config: HfConnectionConfig,
        direct: reqwest::Client,
        live_token: Arc<RwLock<Option<SecretBytes>>>,
        refusals: RefusalEpoch,
    ) -> Self {
        Self {
            config,
            direct,
            live_token,
            refusals,
        }
    }

    /// The events `GET`: `Accept: text/event-stream`, the live token when
    /// there is one, a `cursor` query only when resuming, and no deadline.
    /// [`EventsTransport::open`] does not send one built without a token.
    pub(crate) fn events_request(&self, resume: &Resume) -> Result<(reqwest::Request, BearerMark)> {
        let mut url = parse_api_url(&api::bucket_events_url(&self.config))?;
        if let Resume::Cursor(cursor) = resume {
            url.query_pairs_mut().append_pair("cursor", cursor);
        }
        let request = self
            .direct
            .get(url)
            .header(reqwest::header::ACCEPT, "text/event-stream");
        self.finish(request)
    }

    /// The bucket-info `GET`, under the JSON-API deadline.
    pub(crate) fn info_request(&self) -> Result<(reqwest::Request, BearerMark)> {
        let url = parse_api_url(&api::bucket_info_url(&self.config))?;
        self.finish(self.direct.get(url).timeout(API_REQUEST_TIMEOUT))
    }

    fn finish(&self, request: reqwest::RequestBuilder) -> Result<(reqwest::Request, BearerMark)> {
        let token = self.live_token.read().clone();
        let request = match &token {
            Some(token) => request.header(reqwest::header::AUTHORIZATION, bearer_header(token)?),
            None => request,
        };
        let request = request.build().map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!(
                    "Hugging Face change-feed request could not be built: {}",
                    error.without_url()
                ),
            )
        })?;
        debug_assert_eq!(
            ovstorage_plugin::content_cache::RequestClass::ControlPlane
                .route_to(request.url(), false),
            ovstorage_plugin::content_cache::Route::Direct
        );
        Ok((request, BearerMark::new(token)))
    }

    fn verdict(&self, mark: &BearerMark) -> BearerVerdict {
        if !mark.attached() {
            BearerVerdict::Absent
        } else if self.bearer_is_current(mark) {
            BearerVerdict::Current
        } else {
            BearerVerdict::Stale
        }
    }

    async fn send(
        &self,
        request: reqwest::Request,
        mark: &BearerMark,
    ) -> std::result::Result<reqwest::Response, OpenError> {
        let response = self
            .direct
            .execute(request)
            .await
            .map_err(|error| OpenError::Retry {
                error: map_reqwest_error(error),
                after: None,
            })?;
        promotion::note_answer(&self.refusals, mark.attached(), response.status().as_u16());
        Ok(response)
    }
}

fn parse_api_url(text: &str) -> Result<Url> {
    Url::parse(text).map_err(|_| {
        Error::new(
            ErrorCode::Internal,
            "huggingface endpoint is not an absolute URL",
        )
    })
}

#[async_trait]
impl EventsTransport for HubEvents {
    async fn bucket_answers(&self) -> std::result::Result<(), OpenError> {
        let (request, mark) = self.info_request().map_err(OpenError::Terminal)?;
        let response = self.send(request, &mark).await?;
        judge_info_head(
            response.status(),
            response.headers(),
            self.verdict(&mark),
            SystemTime::now(),
        )
    }

    async fn open(&self, resume: &Resume) -> std::result::Result<Opened, OpenError> {
        let (request, mark) = self.events_request(resume).map_err(OpenError::Terminal)?;
        // A stream is opened only under a token. A connection whose token
        // the Hub has not accepted holds none, and a request without one is
        // the anonymous stream of a public bucket, which the plugin does not
        // serve; it is refused here, before anything is sent.
        if !mark.attached() {
            return Err(OpenError::Terminal(no_token_error()));
        }
        let response = self.send(request, &mark).await?;
        judge_events_head(
            response.status(),
            response.headers(),
            resume,
            self.verdict(&mark),
            SystemTime::now(),
        )?;
        Ok(Opened {
            body: response
                .bytes_stream()
                .map(|chunk| chunk.map_err(map_reqwest_error))
                .boxed(),
            bearer: mark,
        })
    }

    fn bearer_is_current(&self, mark: &BearerMark) -> bool {
        *self.live_token.read() == mark.0
    }

    fn address_root(&self) -> &Url {
        &self.config.address_root
    }
}

/// What a watch answers on a connection that holds no token: one whose
/// token the Hub rejected when it was added and that has been given no
/// other since. The connection is not authenticated, and supplying a token
/// is what makes it watchable.
pub(crate) fn no_token_error() -> Error {
    Error::new(
        ErrorCode::AuthRequired,
        "this huggingface bucket connection holds no token the Hub has accepted, and a \
         bucket is watched only under one",
    )
    .with_context(ErrorContext::Auth {
        connection_id: ConnectionId(String::new()),
        reason: Some("hf_no_accepted_token".into()),
        expired_at: None,
    })
    .with_next_action("supply a token with update_connection_credentials")
}

/// What a first open answers while the events route does not answer as a
/// feed and the answer has not yet persisted.
pub(crate) fn not_served_error() -> Error {
    Error::new(
        ErrorCode::Transient,
        "the Hub did not answer the bucket's change-feed route as a feed",
    )
}

/// The class an events `404` or `410` falls in, given the bucket lookup's
/// answer: the bucket exists, so the route is not served; otherwise whatever
/// the lookup itself was judged as.
pub(crate) fn classify_route_missing(lookup: std::result::Result<(), OpenError>) -> OpenError {
    match lookup {
        Ok(()) => OpenError::Stuck {
            class: Stuck::NotServed,
            error: not_served_error(),
        },
        // The lookup is never judged as a missing route itself.
        Err(OpenError::RouteMissing) => OpenError::Retry {
            error: not_served_error(),
            after: None,
        },
        Err(other) => other,
    }
}

/// The answers both requests judge alike: the credential verdicts, the
/// statuses worth another attempt, and a redirect. `None` leaves the status
/// to the caller.
fn judge_common(
    status: StatusCode,
    headers: &HeaderMap,
    bearer: BearerVerdict,
    now: SystemTime,
) -> Option<OpenError> {
    let code = status.as_u16();
    match code {
        401 => Some(match bearer {
            BearerVerdict::Stale => OpenError::StaleBearer,
            // The Hub answers a request without a token for a bucket it will
            // not show with `401`: not found, with the supply-a-token hint,
            // never a drivable auth flow. No events request is sent without
            // a token, so this is the rule for a lookup that carried none.
            BearerVerdict::Absent => {
                OpenError::Terminal(map_bucket_status(code, Some(headers), true, true))
            }
            BearerVerdict::Current => OpenError::Terminal(map_status(code, Some(headers), false)),
        }),
        403 => Some(OpenError::Terminal(map_status(code, Some(headers), false))),
        429 | 503 => Some(OpenError::Retry {
            error: map_status(code, Some(headers), false),
            after: retry_after(headers, now).map(|delay| delay.min(RETRY_AFTER_CAP)),
        }),
        // `501` is left to the caller: on the events route it means the route
        // is not implemented where the request landed.
        408 | 500 | 502 | 504..=599 => Some(OpenError::Retry {
            error: Error::new(
                ErrorCode::Transient,
                format!("the Hub answered a bucket change-feed request with HTTP {code}"),
            ),
            after: None,
        }),
        // A redirect is not followed: the bucket was renamed or moved.
        300..=399 => Some(OpenError::Stuck {
            class: Stuck::Gone,
            error: map_status(code, Some(headers), bearer == BearerVerdict::Absent),
        }),
        _ => None,
    }
}

/// Judge the response head of an events request. `Ok` is a `200` whose
/// media type is `text/event-stream`. `now` is used only to turn an
/// HTTP-date `Retry-After` into a delay.
pub(crate) fn judge_events_head(
    status: StatusCode,
    headers: &HeaderMap,
    resume: &Resume,
    bearer: BearerVerdict,
    now: SystemTime,
) -> std::result::Result<(), OpenError> {
    if let Some(error) = judge_common(status, headers, bearer, now) {
        return Err(error);
    }
    match status.as_u16() {
        200 if is_event_stream(headers) => Ok(()),
        400 => Err(match resume {
            Resume::Cursor(_) => OpenError::ResumeRefused(Error::new(
                ErrorCode::Transient,
                "the Hub refused the change-feed resume point (HTTP 400)",
            )),
            Resume::Live => OpenError::Terminal(Error::new(
                ErrorCode::Internal,
                "the Hub refused the change-feed request (HTTP 400)",
            )),
        }),
        404 | 410 => Err(OpenError::RouteMissing),
        // `405`, `501`, a `200` of another media type, and any other answer
        // the route gives in place of a stream.
        _ => Err(OpenError::Stuck {
            class: Stuck::NotServed,
            error: not_served_error(),
        }),
    }
}

/// Judge the response head of the bucket lookup. `Ok` means the bucket
/// exists.
pub(crate) fn judge_info_head(
    status: StatusCode,
    headers: &HeaderMap,
    bearer: BearerVerdict,
    now: SystemTime,
) -> std::result::Result<(), OpenError> {
    if let Some(error) = judge_common(status, headers, bearer, now) {
        return Err(error);
    }
    let code = status.as_u16();
    match code {
        200..=299 => Ok(()),
        404 | 410 => Err(OpenError::Stuck {
            class: Stuck::Gone,
            error: map_status(code, Some(headers), bearer == BearerVerdict::Absent),
        }),
        _ => Err(OpenError::Retry {
            error: Error::new(
                ErrorCode::Transient,
                format!("the Hub answered the bucket lookup with HTTP {code}"),
            ),
            after: None,
        }),
    }
}

/// Whether the response declares an event stream. The media type is
/// compared on its essence: the text before any parameter, in any case.
fn is_event_stream(headers: &HeaderMap) -> bool {
    headers
        .get(reqwest::header::CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.split(';').next())
        .is_some_and(|essence| essence.trim().eq_ignore_ascii_case("text/event-stream"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn transport(token: Option<&str>) -> HubEvents {
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
        let config = crate::__test_only_parse_config(&config).unwrap();
        HubEvents::new(
            config,
            crate::build_http_client(false, None).unwrap(),
            Arc::new(RwLock::new(
                token.map(|token| SecretBytes(token.as_bytes().to_vec())),
            )),
            RefusalEpoch::default(),
        )
    }

    fn headers(pairs: &[(&'static str, &str)]) -> HeaderMap {
        let mut headers = HeaderMap::new();
        for (name, value) in pairs {
            headers.insert(*name, value.parse().unwrap());
        }
        headers
    }

    fn event_stream() -> HeaderMap {
        headers(&[("content-type", "text/event-stream")])
    }

    fn status(code: u16) -> StatusCode {
        StatusCode::from_u16(code).unwrap()
    }

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_589_200)
    }

    fn events(
        code: u16,
        headers: &HeaderMap,
        resume: &Resume,
        bearer: BearerVerdict,
    ) -> std::result::Result<(), OpenError> {
        judge_events_head(status(code), headers, resume, bearer, now())
    }

    fn cursor() -> Resume {
        Resume::Cursor("c0".into())
    }

    #[test]
    fn the_events_request_carries_no_deadline_and_asks_for_an_event_stream() {
        let (request, mark) = transport(Some("hf_tok"))
            .events_request(&Resume::Live)
            .unwrap();
        assert_eq!(request.method(), reqwest::Method::GET);
        assert_eq!(request.timeout(), None);
        assert_eq!(
            request.headers().get(reqwest::header::ACCEPT).unwrap(),
            "text/event-stream"
        );
        let bearer = request
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .unwrap();
        assert!(bearer.is_sensitive());
        assert_eq!(bearer.as_bytes(), b"Bearer hf_tok");
        assert!(
            !request
                .headers()
                .contains_key(reqwest::header::ACCEPT_ENCODING)
        );
        assert_eq!(mark, BearerMark::new(Some(SecretBytes(b"hf_tok".to_vec()))));

        // A connection that holds no token builds a request without one,
        // which `open` does not send.
        let (request, mark) = transport(None).events_request(&Resume::Live).unwrap();
        assert!(
            !request
                .headers()
                .contains_key(reqwest::header::AUTHORIZATION)
        );
        assert_eq!(mark, BearerMark::new(None));
    }

    #[test]
    fn the_events_request_spells_at_most_a_cursor_and_no_dangling_question_mark() {
        let transport = transport(Some("hf_tok"));
        let (request, _) = transport.events_request(&Resume::Live).unwrap();
        assert_eq!(
            request.url().as_str(),
            "https://huggingface.co/api/buckets/acme/demo/events"
        );
        let (request, _) = transport
            .events_request(&Resume::Cursor("6af70123000000bd000000".into()))
            .unwrap();
        assert_eq!(
            request.url().as_str(),
            "https://huggingface.co/api/buckets/acme/demo/events?cursor=6af70123000000bd000000"
        );
        // The cursor is opaque: whatever it holds is sent back as one value.
        let (request, _) = transport
            .events_request(&Resume::Cursor("a b&x=y/z".into()))
            .unwrap();
        let pairs: Vec<_> = request.url().query_pairs().into_owned().collect();
        assert_eq!(pairs, [("cursor".to_string(), "a b&x=y/z".to_string())]);
    }

    #[test]
    fn the_bucket_info_request_carries_the_api_deadline() {
        let (request, mark) = transport(Some("hf_tok")).info_request().unwrap();
        assert_eq!(request.method(), reqwest::Method::GET);
        assert_eq!(
            request.url().as_str(),
            "https://huggingface.co/api/buckets/acme/demo"
        );
        assert_eq!(request.timeout(), Some(&API_REQUEST_TIMEOUT));
        assert!(
            request
                .headers()
                .contains_key(reqwest::header::AUTHORIZATION)
        );
        assert_eq!(mark, BearerMark::new(Some(SecretBytes(b"hf_tok".to_vec()))));
    }

    #[test]
    fn the_bearer_mark_follows_the_live_token() {
        let transport = transport(Some("hf_old"));
        let (_, mark) = transport.events_request(&Resume::Live).unwrap();
        assert!(transport.bearer_is_current(&mark));
        assert_eq!(transport.verdict(&mark), BearerVerdict::Current);
        *transport.live_token.write() = Some(SecretBytes(b"hf_new".to_vec()));
        assert!(!transport.bearer_is_current(&mark));
        assert_eq!(transport.verdict(&mark), BearerVerdict::Stale);
        // The same token supplied again is still current.
        *transport.live_token.write() = Some(SecretBytes(b"hf_old".to_vec()));
        assert!(transport.bearer_is_current(&mark));
    }

    #[test]
    fn a_503_with_retry_after_seconds_is_retry_with_that_delay() {
        for code in [503, 429] {
            match events(
                code,
                &headers(&[("retry-after", "7")]),
                &Resume::Live,
                BearerVerdict::Current,
            ) {
                Err(OpenError::Retry { error, after }) => {
                    assert_eq!(error.code(), ErrorCode::ResourceExhausted);
                    assert_eq!(after, Some(Duration::from_secs(7)));
                }
                other => panic!("HTTP {code}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_503_with_an_http_date_retry_after_is_retry_with_the_remaining_delay() {
        let at = httpdate::fmt_http_date(now() + Duration::from_secs(42));
        match events(
            503,
            &headers(&[("retry-after", &at)]),
            &cursor(),
            BearerVerdict::Current,
        ) {
            Err(OpenError::Retry { after, .. }) => {
                assert_eq!(after, Some(Duration::from_secs(42)));
            }
            other => panic!("{other:?}"),
        }
        // A date already past asks for no wait.
        let at = httpdate::fmt_http_date(now() - Duration::from_secs(5));
        match events(
            503,
            &headers(&[("retry-after", &at)]),
            &cursor(),
            BearerVerdict::Current,
        ) {
            Err(OpenError::Retry { after, .. }) => assert_eq!(after, Some(Duration::ZERO)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_retry_after_past_the_cap_is_capped() {
        match events(
            503,
            &headers(&[("retry-after", "86400")]),
            &Resume::Live,
            BearerVerdict::Current,
        ) {
            Err(OpenError::Retry { after, .. }) => assert_eq!(after, Some(RETRY_AFTER_CAP)),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_503_without_retry_after_is_retry_without_a_delay() {
        for odd in [None, Some("soon"), Some("-3")] {
            let headers = match odd {
                Some(value) => headers(&[("retry-after", value)]),
                None => HeaderMap::new(),
            };
            match events(503, &headers, &Resume::Live, BearerVerdict::Current) {
                Err(OpenError::Retry { after, .. }) => assert_eq!(after, None, "{odd:?}"),
                other => panic!("{other:?}"),
            }
        }
        // Other server failures are retried on the reconnect delay.
        for code in [500, 502, 504, 408] {
            match events(
                code,
                &HeaderMap::new(),
                &Resume::Live,
                BearerVerdict::Current,
            ) {
                Err(OpenError::Retry { error, after }) => {
                    assert_eq!(error.code(), ErrorCode::Transient, "HTTP {code}");
                    assert_eq!(after, None);
                }
                other => panic!("HTTP {code}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_events_404_is_classified_by_the_bucket_info_answer() {
        for code in [404, 410] {
            assert!(matches!(
                events(
                    code,
                    &HeaderMap::new(),
                    &Resume::Live,
                    BearerVerdict::Current
                ),
                Err(OpenError::RouteMissing)
            ));
        }
        let info = |code: u16| {
            judge_info_head(
                status(code),
                &HeaderMap::new(),
                BearerVerdict::Current,
                now(),
            )
        };
        // The bucket answers: the route is not served.
        match classify_route_missing(info(200)) {
            OpenError::Stuck { class, error } => {
                assert_eq!(class, Stuck::NotServed);
                assert_eq!(error.code(), ErrorCode::Transient);
            }
            other => panic!("{other:?}"),
        }
        // The bucket is missing too.
        for code in [404, 410] {
            match classify_route_missing(info(code)) {
                OpenError::Stuck { class, error } => {
                    assert_eq!(class, Stuck::Gone);
                    assert_eq!(error.code(), ErrorCode::NotFound);
                }
                other => panic!("HTTP {code}: {other:?}"),
            }
        }
        // Anything else is judged as its own class.
        assert!(matches!(
            classify_route_missing(info(500)),
            OpenError::Retry { after: None, .. }
        ));
        assert!(matches!(
            classify_route_missing(info(403)),
            OpenError::Terminal(error) if error.code() == ErrorCode::PermissionDenied
        ));
        assert!(matches!(
            classify_route_missing(judge_info_head(
                status(401),
                &HeaderMap::new(),
                BearerVerdict::Stale,
                now()
            )),
            OpenError::StaleBearer
        ));
    }

    #[test]
    fn an_events_405_or_501_is_not_served() {
        // `501` is not retried as a server failure: the route is not
        // implemented where the request landed.
        for code in [405, 501] {
            match events(
                code,
                &HeaderMap::new(),
                &Resume::Live,
                BearerVerdict::Current,
            ) {
                Err(OpenError::Stuck { class, error }) => {
                    assert_eq!(class, Stuck::NotServed, "HTTP {code}");
                    assert_eq!(error.code(), ErrorCode::Transient);
                }
                other => panic!("HTTP {code}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_200_that_is_not_an_event_stream_is_not_served() {
        for content_type in [Some("text/html"), Some("application/json"), None] {
            let headers = match content_type {
                Some(value) => headers(&[("content-type", value)]),
                None => HeaderMap::new(),
            };
            assert!(
                matches!(
                    events(200, &headers, &Resume::Live, BearerVerdict::Current),
                    Err(OpenError::Stuck {
                        class: Stuck::NotServed,
                        ..
                    })
                ),
                "{content_type:?}"
            );
        }
    }

    #[test]
    fn an_event_stream_media_type_with_a_parameter_is_accepted() {
        for content_type in [
            "text/event-stream",
            "text/event-stream; charset=utf-8",
            "Text/Event-Stream;charset=UTF-8",
        ] {
            assert!(
                events(
                    200,
                    &headers(&[("content-type", content_type)]),
                    &cursor(),
                    BearerVerdict::Absent
                )
                .is_ok(),
                "{content_type}"
            );
        }
    }

    #[test]
    fn a_redirect_is_gone() {
        for code in [301, 302, 307, 308] {
            match events(
                code,
                &headers(&[("location", "https://huggingface.co/elsewhere")]),
                &Resume::Live,
                BearerVerdict::Current,
            ) {
                Err(OpenError::Stuck { class, error }) => {
                    assert_eq!(class, Stuck::Gone);
                    assert_eq!(error.code(), ErrorCode::NotFound);
                    assert!(error.message().contains("update repo_id"));
                    assert!(!error.message().contains("elsewhere"));
                }
                other => panic!("HTTP {code}: {other:?}"),
            }
            assert!(matches!(
                judge_info_head(
                    status(code),
                    &HeaderMap::new(),
                    BearerVerdict::Current,
                    now()
                ),
                Err(OpenError::Stuck {
                    class: Stuck::Gone,
                    ..
                })
            ));
        }
    }

    #[test]
    fn a_400_to_a_cursor_is_resume_refused_and_to_none_is_terminal() {
        assert!(matches!(
            events(400, &HeaderMap::new(), &cursor(), BearerVerdict::Current),
            Err(OpenError::ResumeRefused(_))
        ));
        match events(
            400,
            &HeaderMap::new(),
            &Resume::Live,
            BearerVerdict::Current,
        ) {
            Err(OpenError::Terminal(error)) => {
                assert_eq!(error.code(), ErrorCode::Internal);
                assert!(error.message().contains("refused the change-feed request"));
            }
            other => panic!("{other:?}"),
        }
    }

    /// A transport against `responder`, sharing `refusals` with the test.
    fn transport_at(
        responder: &ovstorage_plugin_test::Responder,
        token: Option<&str>,
        refusals: &RefusalEpoch,
    ) -> HubEvents {
        let mut config = HashMap::new();
        config.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        config.insert("repo_type".into(), ConfigValue::String("bucket".into()));
        config.insert(
            "endpoint".into(),
            ConfigValue::String(responder.base_url().trim_end_matches('/').to_string()),
        );
        let config = crate::__test_only_parse_config(&config).unwrap();
        HubEvents::new(
            config,
            crate::build_http_client(true, None).unwrap(),
            Arc::new(RwLock::new(
                token.map(|token| SecretBytes(token.as_bytes().to_vec())),
            )),
            refusals.clone(),
        )
    }

    /// A `401` to an events request or a bucket lookup that carried the
    /// connection's token bumps the connection's refusal epoch, so an
    /// operation in flight on the connection sees its bearer refused. A
    /// `401` to a lookup that carried none says nothing about a credential
    /// and bumps nothing.
    #[tokio::test]
    async fn a_401_to_a_request_that_carried_the_bearer_bumps_the_refusal_epoch() {
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};
        let refused = || ScriptedResponse {
            status: 401,
            headers: Vec::new(),
            body: Vec::new(),
        };
        let responder = Responder::start(vec![
            Route::new("GET", "/api/buckets/acme/demo/events", refused()),
            Route::new("GET", "/api/buckets/acme/demo", refused()),
        ])
        .unwrap();

        let refusals = RefusalEpoch::default();
        let tokened = transport_at(&responder, Some("hf_tok"), &refusals);
        match tokened.open(&Resume::Live).await {
            Err(OpenError::Terminal(error)) => {
                assert_eq!(error.code(), ErrorCode::AuthRequired);
            }
            other => panic!("{:?}", other.err()),
        }
        assert_eq!(refusals.get(), 1, "the events 401 is a refusal");
        assert!(matches!(
            tokened.bucket_answers().await,
            Err(OpenError::Terminal(_))
        ));
        assert_eq!(refusals.get(), 2, "the lookup's 401 is a refusal");
        for capture in responder.captures() {
            assert_eq!(capture.header("authorization"), Some("Bearer hf_tok"));
        }

        let refusals = RefusalEpoch::default();
        let bearerless = transport_at(&responder, None, &refusals);
        match bearerless.bucket_answers().await {
            Err(OpenError::Terminal(error)) => assert_eq!(error.code(), ErrorCode::NotFound),
            other => panic!("{other:?}"),
        }
        assert_eq!(refusals.get(), 0, "no bearer was refused");
        assert_eq!(
            responder
                .captures()
                .last()
                .and_then(|capture| capture.header("authorization").map(str::to_string)),
            None
        );
    }

    /// A connection that holds no token opens no stream: the events request
    /// is not sent, whatever the Hub would have answered it. Here the Hub
    /// would serve the stream, as it documents for a public bucket.
    #[tokio::test]
    async fn a_connection_without_a_token_sends_no_events_request() {
        use ovstorage_plugin_test::{Responder, Route, ScriptedResponse};
        let served = ScriptedResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/event-stream".into())],
            body: b"event: ready\ndata: {\"cursor\":\"c0\"}\n\n".to_vec(),
        };
        let responder = Responder::start(vec![Route::new(
            "GET",
            "/api/buckets/acme/demo/events",
            served,
        )])
        .unwrap();
        let refusals = RefusalEpoch::default();

        for resume in [Resume::Live, cursor()] {
            let bearerless = transport_at(&responder, None, &refusals);
            match bearerless.open(&resume).await {
                Err(OpenError::Terminal(error)) => {
                    assert_eq!(error.code(), ErrorCode::AuthRequired);
                    assert!(
                        error
                            .message()
                            .contains("holds no token the Hub has accepted"),
                        "{error}"
                    );
                    assert!(matches!(
                        error.context(),
                        Some(ErrorContext::Auth { reason: Some(reason), .. })
                            if reason == "hf_no_accepted_token"
                    ));
                }
                other => panic!("{:?}", other.err()),
            }
        }
        assert_eq!(responder.captures().len(), 0, "nothing was sent");

        // The same route serves a connection that holds a token.
        let tokened = transport_at(&responder, Some("hf_tok"), &refusals);
        assert!(tokened.open(&Resume::Live).await.is_ok());
        assert_eq!(responder.captures().len(), 1);
    }

    #[test]
    fn a_401_is_terminal_or_stale_by_the_bearer_verdict() {
        match events(401, &event_stream(), &cursor(), BearerVerdict::Current) {
            Err(OpenError::Terminal(error)) => {
                assert_eq!(error.code(), ErrorCode::AuthRequired);
                assert!(matches!(
                    error.context(),
                    Some(ErrorContext::Auth { reason: Some(reason), .. }) if reason == "hf_unauthorized"
                ));
            }
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            events(401, &HeaderMap::new(), &cursor(), BearerVerdict::Stale),
            Err(OpenError::StaleBearer)
        ));
        // No bearer was sent: the bucket is private or missing.
        match events(401, &HeaderMap::new(), &Resume::Live, BearerVerdict::Absent) {
            Err(OpenError::Terminal(error)) => {
                assert_eq!(error.code(), ErrorCode::NotFound);
                assert!(error.message().contains("supply a token"));
            }
            other => panic!("{other:?}"),
        }
        match events(
            403,
            &HeaderMap::new(),
            &Resume::Live,
            BearerVerdict::Current,
        ) {
            Err(OpenError::Terminal(error)) => {
                assert_eq!(error.code(), ErrorCode::PermissionDenied);
            }
            other => panic!("{other:?}"),
        }
    }
}
