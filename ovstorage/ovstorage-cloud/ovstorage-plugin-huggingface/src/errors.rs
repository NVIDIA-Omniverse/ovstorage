// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Mapping of Hub status codes and transport failures onto the SPI error
//! surface, plus the opaque-etag helpers the precondition checks share.

use std::time::{Duration, SystemTime};

use ovstorage_plugin::*;

use crate::api;

/// Map an HTTP status (plus the sanitized `x-error-code`, when present) to
/// the SPI error surface. 401 carries auth context (drives connection
/// parking); 403 deliberately carries none — it is final, not re-auth bait.
pub(crate) fn map_status(
    status: u16,
    headers: Option<&reqwest::header::HeaderMap>,
    anonymous: bool,
) -> Error {
    let code_token = headers.and_then(api::error_code_header);
    let detail = code_token
        .as_deref()
        .map(|code| format!(" (x-error-code: {code})"))
        .unwrap_or_default();
    if status == 401 {
        return Error::new(
            ErrorCode::AuthRequired,
            format!("Hugging Face request requires authentication (HTTP 401){detail}"),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("hf_unauthorized".into()),
            expired_at: None,
        });
    }
    if status == 403 || code_token.as_deref() == Some("GatedRepo") {
        let hint = if code_token.as_deref() == Some("GatedRepo") {
            " — the repository is gated; accept its conditions on the Hub first"
        } else {
            ""
        };
        return Error::new(
            ErrorCode::PermissionDenied,
            format!("Hugging Face request forbidden (HTTP {status}){detail}{hint}"),
        );
    }
    match status {
        404 | 410 => not_found_error(anonymous, code_token.as_deref()),
        405 => Error::new(ErrorCode::Unsupported, "Hugging Face method not allowed"),
        412 => Error::new(
            ErrorCode::PreconditionFailed,
            format!("Hugging Face precondition failed{detail}"),
        )
        .with_context(ErrorContext::Identity {
            new_etag: headers
                .and_then(|h| h.get("etag"))
                .and_then(|v| v.to_str().ok())
                .map(strip_etag_wire_form),
        }),
        400 => Error::new(
            ErrorCode::InvalidArgument,
            format!("Hugging Face rejected the request as malformed (HTTP 400){detail}"),
        ),
        409 => Error::new(
            ErrorCode::Conflict,
            format!("Hugging Face reported a conflict (HTTP 409){detail}"),
        ),
        // A payload the Hub will not take is a backend limit, not malformed
        // input: the same bytes are fine for a backend without the limit.
        413 => Error::new(
            ErrorCode::Unsupported,
            format!("Hugging Face refused the request as too large (HTTP 413){detail}"),
        ),
        416 => Error::new(
            ErrorCode::InvalidArgument,
            "Hugging Face range not satisfiable (HTTP 416)",
        ),
        422 => Error::new(
            ErrorCode::InvalidArgument,
            format!("Hugging Face rejected the request body (HTTP 422){detail}"),
        ),
        408 | 504 => Error::new(
            ErrorCode::DeadlineExceeded,
            format!("Hugging Face request timed out (HTTP {status})"),
        ),
        429 | 503 => Error::new(
            ErrorCode::ResourceExhausted,
            format!("Hugging Face reported rate limiting (HTTP {status})"),
        ),
        500..=599 => Error::new(
            ErrorCode::Transient,
            format!("Hugging Face returned transient status {status}"),
        ),
        // A JSON-API endpoint answers 3xx when the repository has been
        // renamed or moved (`read` handles resolve's redirects itself and
        // never reaches this arm). The client's manual-redirect policy is a
        // bearer-safety decision, so the hop is reported rather than
        // followed.
        300..=399 => Error::new(
            ErrorCode::NotFound,
            format!(
                "Hugging Face answered a redirect (HTTP {status}){detail} — the repository \
                 may have been renamed or moved; update repo_id"
            ),
        ),
        other => Error::new(
            ErrorCode::Unsupported,
            format!("unsupported Hugging Face response status {other}"),
        ),
    }
}

/// [`map_status`] with the one rule a Storage Bucket adds. The Hub answers a
/// request without a bearer for a bucket it will not show (private, or no
/// such bucket) with `401` where a repository gets `404`. A request that
/// carried no credential has none to re-verify, so that `401` states the
/// same fact as the repository `404`: not found, with the supply-a-token
/// hint, never a drivable auth flow.
pub(crate) fn map_bucket_status(
    status: u16,
    headers: Option<&reqwest::header::HeaderMap>,
    anonymous: bool,
    bucket: bool,
) -> Error {
    if status == 401 && anonymous && bucket {
        return not_found_error(true, headers.and_then(api::error_code_header).as_deref());
    }
    map_status(status, headers, anonymous)
}

/// The delay a `Retry-After` header asks for: whole seconds, or an HTTP
/// date measured from `now` (a date already past asks for none). `None`
/// when the header is absent or is neither form.
pub(crate) fn retry_after(
    headers: &reqwest::header::HeaderMap,
    now: SystemTime,
) -> Option<Duration> {
    let raw = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim();
    if let Ok(seconds) = raw.parse::<u64>() {
        return Some(Duration::from_secs(seconds));
    }
    let at = httpdate::parse_http_date(raw).ok()?;
    Some(at.duration_since(now).unwrap_or(Duration::ZERO))
}

/// `NotFound`, with the one HF nuance spelled out: the Hub hides private
/// repositories behind 404, so an anonymous miss may really be a
/// missing token. The hint stays in the message — the code must not become
/// `AuthRequired`, which the host would read as a drivable auth flow.
pub(crate) fn not_found_error(anonymous: bool, code_token: Option<&str>) -> Error {
    let detail = code_token
        .map(|code| format!(" (x-error-code: {code})"))
        .unwrap_or_default();
    let hint = if anonymous {
        " — if the repository is private or gated, supply a token"
    } else {
        ""
    };
    Error::new(
        ErrorCode::NotFound,
        format!("Hugging Face path not found{detail}{hint}"),
    )
}

pub(crate) fn map_reqwest_error(error: reqwest::Error) -> Error {
    // A name the direct client's resolver refused is final: it resolves to
    // a cloud instance-metadata address (`MetadataRefusingResolver`).
    if let Some(refusal) = ovstorage_plugin::metadata_resolver::metadata_refusal(&error) {
        return refusal;
    }
    let timed_out = error.is_timeout();
    let connect_failed = error.is_connect();
    let status = error.status();
    // Drop the URL before it reaches a caller-visible message: `Display`
    // appends `" for url ({url})"`, and a signed CDN URL's query is a
    // credential.
    let error = describe_transport_error(&error.without_url());
    if timed_out {
        return Error::new(
            ErrorCode::Transient,
            format!("Hugging Face request timed out: {error}"),
        );
    }
    if connect_failed {
        return Error::new(
            ErrorCode::Transient,
            format!("Hugging Face connect error: {error}"),
        );
    }
    if let Some(status) = status {
        return map_status(status.as_u16(), None, false);
    }
    Error::new(
        ErrorCode::Transient,
        format!("Hugging Face HTTP error: {error}"),
    )
}

/// Render a transport error with its cause chain. `reqwest::Error`'s own
/// `Display` names only the phase ("error sending request"); the reason — a
/// refused connection, a rejected proxy certificate — lives in the sources, and
/// it is the part an operator debugging a cache hop needs. Sources name hosts
/// and OS errors, never the request URL, so the redaction `without_url`
/// performs holds.
pub(crate) use ovstorage_plugin::content_cache::reqwest::describe_transport_error;

/// Strip RFC 7232 quoting and the `W/` weak prefix so the SPI's `if_match`
/// string is the opaque token.
pub(crate) fn strip_etag_wire_form(raw: &str) -> String {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix("W/").unwrap_or(trimmed);
    body.trim_matches('"').to_string()
}

pub(crate) fn check_etag(expected: Option<&str>, actual: Option<&str>) -> Result<()> {
    let Some(expected) = expected else {
        return Ok(());
    };
    if expected.is_empty() {
        return Ok(());
    }
    // The Hugging Face SPI etag is an opaque token (the git blob oid or the
    // LFS content sha256), so `if_match` is an exact-byte comparison. A caller
    // value spelled like a weak HTTP tag (`W/…`) is compared literally too — it
    // is not special-cased into always passing.
    let etag_mismatch = actual != Some(expected);
    if etag_mismatch {
        Err(Error::new(
            ErrorCode::PreconditionFailed,
            "Hugging Face object etag changed",
        )
        .with_context(ErrorContext::Identity {
            new_etag: actual.map(str::to_string),
        }))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn map_status_401_is_auth_required_with_context() {
        let err = map_status(401, None, false);
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        match err.context() {
            Some(ErrorContext::Auth { reason, .. }) => {
                assert_eq!(reason.as_deref(), Some("hf_unauthorized"));
            }
            other => panic!("expected auth context, got {other:?}"),
        }
    }

    #[test]
    fn retry_after_reads_seconds_and_http_dates() {
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_794_589_200);
        let header = |value: &str| {
            let mut headers = reqwest::header::HeaderMap::new();
            headers.insert(reqwest::header::RETRY_AFTER, value.parse().unwrap());
            headers
        };
        assert_eq!(retry_after(&reqwest::header::HeaderMap::new(), now), None);
        assert_eq!(retry_after(&header("5"), now), Some(Duration::from_secs(5)));
        assert_eq!(retry_after(&header(" 0 "), now), Some(Duration::ZERO));
        let later = httpdate::fmt_http_date(now + Duration::from_secs(90));
        assert_eq!(
            retry_after(&header(&later), now),
            Some(Duration::from_secs(90))
        );
        let earlier = httpdate::fmt_http_date(now - Duration::from_secs(90));
        assert_eq!(retry_after(&header(&earlier), now), Some(Duration::ZERO));
        for odd in ["soon", "-3", "1.5"] {
            assert_eq!(retry_after(&header(odd), now), None, "{odd}");
        }
    }

    /// A `401` to a request that carried no bearer is `NotFound` with the
    /// hint on a bucket only; every other answer is the shared mapping.
    #[test]
    fn a_bearerless_401_on_a_bucket_is_not_found_with_the_hint() {
        let err = map_bucket_status(401, None, true, true);
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert!(err.message().contains("supply a token"));
        assert_eq!(
            map_bucket_status(401, None, false, true).code(),
            ErrorCode::AuthRequired
        );
        assert_eq!(
            map_bucket_status(401, None, true, false).code(),
            ErrorCode::AuthRequired
        );
        assert_eq!(
            map_bucket_status(403, None, true, true).code(),
            ErrorCode::PermissionDenied
        );
    }

    #[test]
    fn map_status_403_is_permission_denied_no_context() {
        let err = map_status(403, None, false);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.context().is_none());
    }

    #[test]
    fn x_error_code_header_refines_the_mapping() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-error-code", "RevisionNotFound".parse().unwrap());
        let err = map_status(404, Some(&headers), false);
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert!(err.message().contains("RevisionNotFound"));

        let mut gated = reqwest::header::HeaderMap::new();
        gated.insert("x-error-code", "GatedRepo".parse().unwrap());
        let err = map_status(403, Some(&gated), false);
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.message().contains("gated"));
    }

    #[test]
    fn a_private_repo_404_without_a_token_stays_not_found() {
        let err = map_status(404, None, true);
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert!(err.message().contains("supply a token"));
        let err = map_status(404, None, false);
        assert!(!err.message().contains("supply a token"));
    }

    /// The write-side statuses: a malformed or unprocessable body is the
    /// caller's argument, a conflict is a conflict, and a payload the Hub
    /// will not take is a backend limit rather than bad input.
    #[test]
    fn write_side_statuses_map_without_echoing_the_body() {
        assert_eq!(
            map_status(400, None, false).code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(map_status(409, None, false).code(), ErrorCode::Conflict);
        assert_eq!(map_status(413, None, false).code(), ErrorCode::Unsupported);
        let unprocessable = map_status(422, None, false);
        assert_eq!(unprocessable.code(), ErrorCode::InvalidArgument);
        assert!(unprocessable.message().contains("HTTP 422"));
    }

    #[test]
    fn status_table_matches_the_shared_convention() {
        assert_eq!(map_status(405, None, false).code(), ErrorCode::Unsupported);
        assert_eq!(
            map_status(408, None, false).code(),
            ErrorCode::DeadlineExceeded
        );
        assert_eq!(
            map_status(504, None, false).code(),
            ErrorCode::DeadlineExceeded
        );
        assert_eq!(
            map_status(416, None, false).code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            map_status(429, None, false).code(),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(
            map_status(503, None, false).code(),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(map_status(500, None, false).code(), ErrorCode::Transient);
        assert_eq!(map_status(599, None, false).code(), ErrorCode::Transient);
        // A JSON-API 3xx is a renamed/moved repository, reported as NotFound
        // with actionable guidance rather than a terminal Unsupported.
        let moved = map_status(307, None, false);
        assert_eq!(moved.code(), ErrorCode::NotFound);
        assert!(moved.message().contains("renamed or moved"));
        assert_eq!(map_status(100, None, false).code(), ErrorCode::Unsupported);
    }

    #[test]
    fn map_status_412_without_etag_carries_identity_context() {
        let empty_headers = reqwest::header::HeaderMap::new();
        let mut invalid_headers = reqwest::header::HeaderMap::new();
        invalid_headers.insert(
            "etag",
            reqwest::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        for headers in [None, Some(&empty_headers), Some(&invalid_headers)] {
            let err = map_status(412, headers, false);
            assert_eq!(err.code(), ErrorCode::PreconditionFailed);
            assert_eq!(
                err.context(),
                Some(&ErrorContext::Identity { new_etag: None })
            );
        }
    }

    #[test]
    fn map_status_412_carries_the_new_etag() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("etag", "\"abc123\"".parse().unwrap());
        let err = map_status(412, Some(&headers), false);
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        match err.context() {
            Some(ErrorContext::Identity { new_etag }) => {
                assert_eq!(new_etag.as_deref(), Some("abc123"));
            }
            other => panic!("expected identity context, got {other:?}"),
        }
    }

    #[test]
    fn if_match_compares_the_opaque_token_exactly() {
        assert!(check_etag(Some("abc"), Some("abc")).is_ok());
        assert!(check_etag(None, Some("anything")).is_ok());
        let err = check_etag(Some("abc"), Some("def")).unwrap_err();
        assert_eq!(err.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            err.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("def".into()),
            })
        );
        // A caller value spelled like a weak HTTP tag is NOT special-cased
        // into always passing — the SPI token is opaque and compared literally.
        assert!(check_etag(Some("W/abc"), Some("def")).is_err());
        assert!(check_etag(Some("W/abc"), Some("W/abc")).is_ok());
    }
}
