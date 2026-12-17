// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Server pushback for retrying idempotent Storage Service reads. The service's
//! proxy sheds load with `UNAVAILABLE` ("reset reason: overflow") or
//! `RESOURCE_EXHAUSTED`. The host `retry` layer uses its own backoff because
//! gRPC status metadata does not cross the plugin ABI.

use std::cell::Cell;
use std::future::Future;
use std::time::{Duration, SystemTime};

use ovstorage::retry::{RetryConfig, RetryStep, with_http_retry_async_cancellable};
use ovstorage_plugin::{Error, ErrorCode, Result};
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use tonic::{Code, Response, Status, Streaming};

/// Five attempts with doubling full-jitter backoff starting at 100 ms match
/// the `retry` layer's defaults. The 5 s maximum also caps server-requested waits.
pub const READ_RETRY: RetryConfig = RetryConfig {
    initial_delay_ms: 100,
    max_delay_ms: 5_000,
    max_attempts: 5,
};

/// Replaying a slow transport failure can repeat the full RPC timeout.
const MAX_RETRYABLE_ATTEMPT_DURATION: Duration = Duration::from_secs(5);

fn shed_by_service(code: ErrorCode) -> bool {
    matches!(code, ErrorCode::Transient | ErrorCode::ResourceExhausted)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pushback {
    After(Duration),
    DoNotRetry,
}

const GRPC_PUSHBACK: &str = "grpc-retry-pushback-ms";
const RETRY_AFTER: &str = "retry-after";

pub(crate) fn pushback_of(status: &Status) -> Option<Pushback> {
    if !matches!(status.code(), Code::Unavailable | Code::ResourceExhausted) {
        return None;
    }
    let metadata = status.metadata();
    if let Some(value) = metadata.get(GRPC_PUSHBACK) {
        // gRFC A6 defines a signed 32-bit millisecond value.
        return Some(
            match value.to_str().ok().and_then(|s| s.parse::<i32>().ok()) {
                Some(ms) if ms >= 0 => Pushback::After(Duration::from_millis(ms as u64)),
                _ => Pushback::DoNotRetry,
            },
        );
    }
    let value = metadata.get(RETRY_AFTER)?.to_str().ok()?;
    retry_after_delay(value, SystemTime::now()).map(Pushback::After)
}

/// A streaming RPC can send its retry hint in the initial headers and its
/// overload status in the trailers. A hint on that status takes precedence.
pub(crate) async fn read_message<T>(
    response: &mut Response<Streaming<T>>,
) -> std::result::Result<Option<T>, Status> {
    response.get_mut().message().await.map_err(|mut status| {
        if matches!(status.code(), Code::Unavailable | Code::ResourceExhausted)
            && pushback_of(&status).is_none()
        {
            for key in [GRPC_PUSHBACK, RETRY_AFTER] {
                if let Some(value) = response.metadata().get(key) {
                    status.metadata_mut().insert(key, value.clone());
                }
            }
        }
        status
    })
}

fn retry_after_delay(value: &str, now: SystemTime) -> Option<Duration> {
    if value.bytes().all(|b| b.is_ascii_digit()) {
        return value.parse().ok().map(Duration::from_secs);
    }
    let date = httpdate::parse_http_date(value).ok()?;
    Some(date.duration_since(now).unwrap_or_default())
}

tokio::task_local! {
    static PUSHBACK: Cell<Option<Pushback>>;
}

pub(crate) fn note_pushback(status: &Status) {
    let _ = PUSHBACK.try_with(|slot| {
        if let Some(pushback) = pushback_of(status) {
            slot.set(Some(pushback));
        }
    });
}

pub(crate) async fn with_pushback_scope<T>(
    attempt: impl Future<Output = T>,
) -> (T, Option<Pushback>) {
    PUSHBACK
        .scope(Cell::new(None), async {
            let value = attempt.await;
            (value, PUSHBACK.with(Cell::get))
        })
        .await
}

/// Restore a concurrent RPC's pushback only when the caller selects its error.
pub(crate) fn propagate_pushback<T>(
    (result, pushback): (Result<T>, Option<Pushback>),
) -> Result<T> {
    result.inspect_err(|_| {
        let _ = PUSHBACK.try_with(|slot| slot.set(pushback));
    })
}

/// Run a replayable read within the caller's retry budget and cancellation scope.
pub(crate) async fn retry_read<T, F, Fut>(
    retry: &RetryConfig,
    cancel: Option<&CancellationToken>,
    attempt: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    retry_read_after(retry, 0, Duration::ZERO, cancel, attempt).await
}

/// Continue a listing's budget on its first pull. Earlier failed opens count
/// toward both the attempt limit and the doubling backoff. The successful
/// open and its first pull share the same attempt-duration budget.
pub(crate) async fn retry_read_after<T, F, Fut>(
    retry: &RetryConfig,
    failed_opens: u32,
    mut open_duration: Duration,
    cancel: Option<&CancellationToken>,
    mut attempt: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut remaining = *retry;
    remaining.max_attempts -= failed_opens;
    for _ in 0..failed_opens {
        remaining.initial_delay_ms = remaining
            .initial_delay_ms
            .saturating_mul(2)
            .min(remaining.max_delay_ms);
    }
    let mut attempts = failed_opens;
    let retries = with_http_retry_async_cancellable(&remaining, cancel, |_| {
        attempts += 1_u32;
        let started = Instant::now();
        let window =
            MAX_RETRYABLE_ATTEMPT_DURATION.saturating_sub(std::mem::take(&mut open_duration));
        // A factory can map a status synchronously before returning its future.
        let (future, initial_pushback) =
            PUSHBACK.sync_scope(Cell::new(None), || (attempt(), PUSHBACK.with(Cell::get)));
        async move {
            let (result, pushback) = with_pushback_scope(future).await;
            match result {
                Ok(value) => RetryStep::Done(value),
                Err(error) if !shed_by_service(error.code()) || started.elapsed() >= window => {
                    RetryStep::Failed(error)
                }
                Err(error) => match pushback.or(initial_pushback) {
                    Some(Pushback::DoNotRetry) => RetryStep::Failed(error),
                    Some(Pushback::After(delay)) => RetryStep::RetryAfter(error, Some(delay)),
                    None => RetryStep::RetryAfter(error, None),
                },
            }
        }
    });
    retries.await.map_err(|error| {
        if !shed_by_service(error.code()) {
            return error;
        }
        let mut exhausted = Error::new(
            error.code(),
            format!("{} (gave up after {attempts} attempts)", error.message()),
        );
        if let Some(context) = error.context() {
            exhausted = exhausted.with_context(context.clone());
        }
        if let Some(action) = error.next_action() {
            exhausted = exhausted.with_next_action(action);
        }
        exhausted
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::convert::map_status;
    use ovstorage_plugin::ErrorContext;
    use std::future::ready;

    fn status(code: Code, ms: Option<&str>, retry_after: Option<&str>) -> Status {
        let mut status = Status::new(code, "reset reason: overflow");
        for (key, value) in [("grpc-retry-pushback-ms", ms), ("retry-after", retry_after)] {
            if let Some(value) = value {
                status.metadata_mut().insert(key, value.parse().unwrap());
            }
        }
        status
    }

    #[test]
    fn grpc_pushback_takes_precedence() {
        for retry_after in [None, Some("3")] {
            assert_eq!(
                pushback_of(&status(Code::Unavailable, Some("125"), retry_after)),
                Some(Pushback::After(Duration::from_millis(125)))
            );
        }
        for ms in ["-1", "invalid", "2147483648"] {
            assert_eq!(
                pushback_of(&status(Code::ResourceExhausted, Some(ms), Some("3"))),
                Some(Pushback::DoNotRetry)
            );
        }
    }

    #[test]
    fn retry_after_accepts_whole_seconds() {
        assert_eq!(
            pushback_of(&status(Code::ResourceExhausted, None, Some("3"))),
            Some(Pushback::After(Duration::from_secs(3)))
        );
        for value in [None, Some("-1"), Some("+3"), Some("invalid")] {
            assert_eq!(pushback_of(&status(Code::Unavailable, None, value)), None);
        }
    }

    #[test]
    fn retry_after_http_date_waits_until_the_date() {
        let now = httpdate::parse_http_date("Wed, 21 Oct 2015 07:28:00 GMT").unwrap();
        assert_eq!(
            retry_after_delay("Wed, 21 Oct 2015 07:28:03 GMT", now),
            Some(Duration::from_secs(3))
        );
        assert_eq!(
            retry_after_delay("Wed, 21 Oct 2015 07:27:59 GMT", now),
            Some(Duration::ZERO)
        );
    }

    #[test]
    fn non_overload_status_ignores_pushback() {
        assert_eq!(pushback_of(&status(Code::NotFound, Some("0"), None)), None);
    }

    #[tokio::test]
    async fn map_status_records_pushback_for_one_attempt() {
        let (error, pushback) =
            with_pushback_scope(async { map_status(status(Code::Unavailable, Some("0"), None)) })
                .await;
        assert_eq!(pushback, Some(Pushback::After(Duration::ZERO)));
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(
            error.message(),
            "omniverse-storage-service: reset reason: overflow"
        );
        assert_eq!(with_pushback_scope(async {}).await.1, None);
    }

    #[test]
    fn note_pushback_outside_a_scope_is_harmless() {
        note_pushback(&status(Code::ResourceExhausted, Some("125"), None));
    }

    #[tokio::test(start_paused = true)]
    async fn shed_reads_recover_on_the_third_attempt() {
        for code in [ErrorCode::Transient, ErrorCode::ResourceExhausted] {
            let mut calls = 0;
            let value = retry_read(&READ_RETRY, None, || {
                calls += 1;
                ready(if calls < 3 {
                    Err(Error::new(code, "service busy"))
                } else {
                    Ok(42)
                })
            })
            .await
            .unwrap();
            assert_eq!(value, 42);
            assert_eq!(calls, 3);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn slow_transport_failure_finishes_without_another_attempt() {
        let duration = Duration::from_secs(20);
        let started = Instant::now();
        let mut calls = 0;
        let error = retry_read(&READ_RETRY, None, || {
            calls += 1;
            async {
                tokio::time::sleep(duration).await;
                Err::<(), _>(Error::new(ErrorCode::Transient, "http2 error"))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(started.elapsed(), duration);
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(error.message().contains("http2 error"));
    }

    #[tokio::test(start_paused = true)]
    async fn listing_open_and_first_poll_share_the_slow_attempt_cutoff() {
        let mut calls = 0;
        let error = retry_read_after(&READ_RETRY, 0, Duration::from_secs(3), None, || {
            calls += 1;
            async {
                tokio::time::sleep(Duration::from_secs(2)).await;
                Err::<(), _>(Error::new(ErrorCode::Transient, "first frame failed"))
            }
        })
        .await
        .unwrap_err();
        assert_eq!(calls, 1);
        assert_eq!(error.code(), ErrorCode::Transient);
    }

    #[tokio::test(start_paused = true)]
    async fn non_shed_errors_return_unchanged_on_the_first_attempt() {
        for code in [ErrorCode::NotFound, ErrorCode::DeadlineExceeded] {
            let original = Error::new(code, "read failed");
            let mut calls = 0;
            let error = retry_read(&READ_RETRY, None, || {
                calls += 1;
                ready(Err::<(), _>(original.clone()))
            })
            .await
            .unwrap_err();
            assert_eq!(calls, 1);
            assert_eq!(error, original);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn exhausted_reads_preserve_the_last_error_and_report_attempts() {
        let context = ErrorContext::Identity {
            new_etag: Some("etag".into()),
        };
        let mut calls = 0;
        let error = retry_read(&READ_RETRY, None, || {
            calls += 1;
            let error = Error::new(ErrorCode::Transient, format!("busy on call {calls}"))
                .with_context(context.clone())
                .with_next_action("try later");
            ready(Err::<(), _>(error))
        })
        .await
        .unwrap_err();
        assert_eq!(calls, READ_RETRY.max_attempts);
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(
            error.message(),
            format!("busy on call {calls} (gave up after {calls} attempts)")
        );
        assert_eq!(error.context(), Some(&context));
        assert_eq!(error.next_action(), Some("try later"));
    }

    #[tokio::test(start_paused = true)]
    async fn server_pushback_sets_the_wait_up_to_the_configured_maximum() {
        let future_date = httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(60));
        for (ms, retry_after, expected_ms) in [
            (Some("700"), None, 700),
            (Some("9000"), None, READ_RETRY.max_delay_ms),
            (None, Some(future_date.as_str()), READ_RETRY.max_delay_ms),
        ] {
            let mut calls = Vec::new();
            retry_read(&READ_RETRY, None, || {
                calls.push(Instant::now());
                let first = calls.len() == 1;
                async move {
                    if first {
                        Err(map_status(status(Code::Unavailable, ms, retry_after)))
                    } else {
                        Ok(())
                    }
                }
            })
            .await
            .unwrap();
            assert_eq!(calls.len(), 2);
            assert_eq!(calls[1] - calls[0], Duration::from_millis(expected_ms));
        }
    }

    #[tokio::test(start_paused = true)]
    async fn invalid_pushback_ends_the_loop_immediately() {
        for ms in ["-1", "2147483648"] {
            let mut calls = 0;
            let error = retry_read(&READ_RETRY, None, || {
                calls += 1;
                ready(Err::<(), _>(map_status(status(
                    Code::Unavailable,
                    Some(ms),
                    None,
                ))))
            })
            .await
            .unwrap_err();
            assert_eq!(calls, 1);
            assert_eq!(error.code(), ErrorCode::Transient);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_interrupts_a_pushback_wait() {
        let cancel = CancellationToken::new();
        let mut calls = 0;
        let read = retry_read(&READ_RETRY, Some(&cancel), || {
            calls += 1;
            async { Err::<(), _>(map_status(status(Code::Unavailable, Some("700"), None))) }
        });
        let started = Instant::now();
        let (result, ()) = tokio::join!(read, async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            cancel.cancel();
        });
        assert_eq!(result.unwrap_err().code(), ErrorCode::Cancelled);
        assert_eq!(started.elapsed(), Duration::from_millis(100));
        assert_eq!(calls, 1);
    }
}
