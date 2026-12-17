// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Time bounds for the calls that set a connection up.
//!
//! Adding a connection, rediscovering its roots after an authenticated
//! transition, and a watcher's address-space snapshot each run the same
//! read-only calls: the auth-config and OIDC documents and the services
//! document (HTTP), channel setup, `ListTopLevelAddresses` and `ListRoutes`
//! (concurrently), then two capability probes per published root. An add
//! makes the two listing calls once, in credential validation; the add's root
//! discovery reuses that answer. A host bounds the whole add
//! with its own cancellation (Kit cancels at 60 s), so a single stalled call
//! must not be able to spend that budget on its own.
//!
//! Every such call runs under `with_setup_deadline` (HTTP requests through
//! `send_idempotent`, which also reads the body under the deadline): each
//! attempt has its own deadline, and an attempt whose deadline expires is
//! retried with the shared jittered backoff of `ovstorage-retry`. Only an
//! expired deadline is retried here. An answer the service gives, error or
//! not, is returned to the caller unchanged, so the call keeps its existing
//! error handling. The token grant a connection's credentials are seeded with
//! is not idempotent (a refresh-token grant spends its token), so it has one
//! attempt under `once_within_setup_deadline` and is never retried.
//!
//! The bound is chosen where setup makes the call. The auth-config and OIDC
//! documents are read by setup and also by a run-time renewal or sign-in that
//! finds them missing, so their helpers take a [`CallDeadline`] from the
//! caller; the run-time reads, like the grants that renew tokens, keep no
//! deadline of their own. A channel connect is the exception, bounded wherever
//! it runs: one channel carries every call to its endpoint, so a handshake that
//! never finishes would hold all of them, at setup or later.
//!
//! The stack's retry Layer does not cover these calls: they run inside
//! `add_connection` and the credential transitions, not inside a routed
//! operation it wraps. That is why this crate retries them itself, and why it
//! retries nothing but a deadline expiry.
//!
//! Every root is probed: a probe's stall can come from the root's own
//! address, so one root's stall says nothing about another root's answer.
//! Each probe kind is scheduled on its own, without waiting on the listing
//! order, so a root whose probe stalls holds only its own slot for one
//! setup-call bound while the other roots are probed.

use std::future::Future;
use std::time::{Duration, Instant};

use ovstorage::retry::{RetryConfig, with_retry_async};
use ovstorage_plugin::{Error, ErrorCode, Result};

/// How long one attempt of a setup call may take, channel setup included.
///
/// A healthy setup call answers in well under a second, even against the
/// slow deployments seen in Kit CI, where Client Library 2 signs in and lists
/// every root in 1–5 s. Ten seconds leaves an order of magnitude for a slow
/// network. With [`SETUP_CALL_ATTEMPTS`] attempts, one stalled call costs at
/// most about 20 s, a third of the 60 s Kit allows a whole add.
pub const SETUP_CALL_DEADLINE: Duration = Duration::from_secs(10);

/// Attempts per setup call: the first, and one retry after its deadline expires.
pub const SETUP_CALL_ATTEMPTS: u32 = 2;

/// How many roots have each capability probe in flight at once on a
/// connection, across every discovery running on it.
///
/// The two probes (`GetFolderMode` and `GetOptimisticLockingSupport`) are
/// scheduled separately, so at most twice this many probe RPCs are in flight
/// on the connection. That is far below an HTTP/2 connection's stream limit,
/// and small enough that one add does not turn into a burst the service's
/// proxy sheds as overload (its Envoy circuit breaker resets excess pending
/// requests with `reset reason: overflow`). A deployment with more roots than
/// this takes one more probe round trip per this many roots, rather than two
/// per root.
pub const ROOT_PROBE_CONCURRENCY: usize = 8;

const SETUP_CALL_RETRY: RetryConfig = RetryConfig {
    initial_delay_ms: 100,
    max_delay_ms: 1_000,
    max_attempts: SETUP_CALL_ATTEMPTS,
};

/// Run `attempt` under [`SETUP_CALL_DEADLINE`], starting it again when that
/// deadline expires, up to [`SETUP_CALL_ATTEMPTS`] times.
///
/// Returns the output of the first attempt that finishes in time, whatever
/// it is. Returns [`ErrorCode::DeadlineExceeded`] when every attempt ran out
/// of time. `call` names the call in that error. Use this only for idempotent,
/// read-only calls: an attempt that ran out of time may still have reached
/// the service.
pub(crate) async fn with_setup_deadline<T, F, Fut>(call: &'static str, attempt: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = T>,
{
    with_deadline(call, SETUP_CALL_DEADLINE, &SETUP_CALL_RETRY, attempt).await
}

async fn with_deadline<T, F, Fut>(
    call: &'static str,
    deadline: Duration,
    retry: &RetryConfig,
    mut attempt: F,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = T>,
{
    with_retry_async(retry, || {
        let attempt = attempt();
        async move {
            tokio::time::timeout(deadline, attempt).await.map_err(|_| {
                Error::new(
                    ErrorCode::DeadlineExceeded,
                    format!(
                        "omniverse-storage-service: {call} did not finish within its {} s setup deadline",
                        deadline.as_secs_f32()
                    ),
                )
            })
        }
    })
    .await
}

/// Run `call`, a setup call that must not be repeated, once under
/// [`SETUP_CALL_DEADLINE`]. Returns its result, or
/// [`ErrorCode::DeadlineExceeded`] when it does not finish in time; the call
/// is then abandoned, as a host's cancellation would abandon it.
pub(crate) async fn once_within_setup_deadline<T>(
    call: &'static str,
    attempt: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(SETUP_CALL_DEADLINE, attempt)
        .await
        .unwrap_or_else(|_| {
            Err(Error::new(
                ErrorCode::DeadlineExceeded,
                format!(
                    "omniverse-storage-service: {call} did not finish within its {} s setup deadline",
                    SETUP_CALL_DEADLINE.as_secs_f32()
                ),
            ))
        })
}

/// Whether an HTTP request runs under the setup deadline.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CallDeadline {
    /// Setup makes the request: each attempt has [`SETUP_CALL_DEADLINE`], and
    /// an attempt that runs out of it is sent again, up to
    /// [`SETUP_CALL_ATTEMPTS`] times.
    Setup,
    /// A run-time caller makes the request: it is sent once, with no deadline
    /// of its own, and the caller's cancellation is what bounds it.
    Unbounded,
}

/// An HTTP answer to a setup request. A successful answer's body is read
/// under the same deadline as the request; any other status is decided by the
/// status alone, so its body is empty and never read.
pub(crate) struct HttpAnswer {
    pub status: reqwest::StatusCode,
    pub body: std::result::Result<Vec<u8>, reqwest::Error>,
}

/// Send the idempotent request `request` builds and, for a successful status,
/// read its body, under `deadline`. Under [`CallDeadline::Setup`] an attempt
/// that does not finish within [`SETUP_CALL_DEADLINE`] is built and sent
/// again. The outer error is the deadline running out on every attempt; the
/// inner one is a request the transport could not send.
pub(crate) async fn send_idempotent<F>(
    call: &'static str,
    deadline: CallDeadline,
    request: F,
) -> Result<std::result::Result<HttpAnswer, reqwest::Error>>
where
    F: Fn() -> reqwest::RequestBuilder,
{
    let attempt = || {
        let request = request();
        async move {
            let response = request.send().await?;
            let status = response.status();
            let body = if status.is_success() {
                response.bytes().await.map(|body| body.to_vec())
            } else {
                Ok(Vec::new())
            };
            Ok(HttpAnswer { status, body })
        }
    };
    match deadline {
        CallDeadline::Setup => with_setup_deadline(call, attempt).await,
        CallDeadline::Unbounded => Ok(attempt().await),
    }
}

/// Reports, at debug level, how long one setup phase ran: once, when the
/// phase finishes with its outcome, or when it is dropped unfinished (the
/// caller's cancellation), as `cancelled`. A slow add shows where its time
/// went whichever way it ended.
pub(crate) struct PhaseTimer {
    phase: &'static str,
    scope: String,
    started: Instant,
    roots: Option<u64>,
    reused: Option<bool>,
    outcome: Option<&'static str>,
}

impl PhaseTimer {
    /// Start timing `phase` of the setup `scope` names (a connection id, or
    /// the redacted service URL).
    pub(crate) fn start(phase: &'static str, scope: impl Into<String>) -> Self {
        Self {
            phase,
            scope: scope.into(),
            started: Instant::now(),
            roots: None,
            reused: None,
            outcome: None,
        }
    }

    /// Record how many roots the phase covers.
    pub(crate) fn roots(&mut self, roots: usize) {
        self.roots = Some(roots as u64);
    }

    /// Record whether the phase reused an answer it already held instead of
    /// asking the service: a listing that reuses validation's answer reports
    /// `ok` in about 0 ms, and this is what tells it from a fast call.
    pub(crate) fn reused(&mut self, reused: bool) {
        self.reused = Some(reused);
    }

    /// Finish the phase with `result`'s outcome ([`Self::outcome_of`]), and
    /// pass `result` on.
    pub(crate) fn finish<T>(self, result: Result<T>) -> Result<T> {
        let outcome = match &result {
            Ok(_) => "ok",
            Err(error) => Self::outcome_of(error),
        };
        self.finish_as(outcome);
        result
    }

    /// Finish the phase with `outcome`.
    pub(crate) fn finish_as(mut self, outcome: &'static str) {
        self.outcome = Some(outcome);
    }

    /// The outcome a phase that ended in `error` reports: `cancelled` for a
    /// cancellation, `error` for anything else.
    pub(crate) fn outcome_of(error: &Error) -> &'static str {
        if error.code() == ErrorCode::Cancelled {
            "cancelled"
        } else {
            "error"
        }
    }
}

impl Drop for PhaseTimer {
    fn drop(&mut self) {
        tracing::debug!(
            target: "ovstorage.omniverse_storage_service.setup",
            plugin = "omniverse-storage-service",
            scope = %self.scope,
            phase = self.phase,
            outcome = self.outcome.unwrap_or("cancelled"),
            roots = self.roots,
            reused = self.reused,
            elapsed_ms = self.started.elapsed().as_millis() as u64,
            "omniverse-storage-service: setup phase finished",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};

    const RETRY: RetryConfig = RetryConfig {
        initial_delay_ms: 1,
        max_delay_ms: 1,
        max_attempts: 2,
    };

    #[tokio::test(start_paused = true)]
    async fn an_expired_attempt_is_retried_and_its_successor_answers() {
        let attempts = Arc::new(AtomicU32::new(0));
        let counter = attempts.clone();
        let answer = with_deadline("Probe", Duration::from_secs(10), &RETRY, || {
            let counter = counter.clone();
            async move {
                if counter.fetch_add(1, Ordering::SeqCst) == 0 {
                    std::future::pending::<()>().await;
                }
                7
            }
        })
        .await
        .unwrap();
        assert_eq!(answer, 7);
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
    }

    #[tokio::test(start_paused = true)]
    async fn every_attempt_expiring_reports_deadline_exceeded() {
        let attempts = Arc::new(AtomicU32::new(0));
        let counter = attempts.clone();
        let started = tokio::time::Instant::now();
        let error = with_deadline("Probe", Duration::from_secs(10), &RETRY, || {
            counter.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>()
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::DeadlineExceeded);
        assert!(error.message().contains("Probe"), "{error:?}");
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(started.elapsed() < Duration::from_secs(21));
    }

    #[tokio::test]
    async fn a_status_that_decides_the_answer_is_returned_without_reading_its_body() {
        use tokio::io::AsyncWriteExt;
        // The server sends a 404's headers and then stalls its body.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/api/v1/auth-config",
            listener.local_addr().unwrap()
        );
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            stream
                .write_all(b"HTTP/1.1 404 Not Found\r\ncontent-length: 64\r\n\r\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });
        let client = reqwest::Client::new();
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            send_idempotent("auth-config", CallDeadline::Setup, || client.get(&url)),
        )
        .await
        .expect("the 404 is returned without waiting on its body")
        .unwrap()
        .unwrap();
        assert_eq!(answer.status, reqwest::StatusCode::NOT_FOUND);
        assert_eq!(answer.body.unwrap(), Vec::<u8>::new());
        server.abort();
    }

    #[tokio::test(start_paused = true)]
    async fn an_answered_error_is_returned_without_a_retry() {
        let attempts = Arc::new(AtomicU32::new(0));
        let counter = attempts.clone();
        let answer: std::result::Result<(), &str> =
            with_deadline("Probe", Duration::from_secs(10), &RETRY, || {
                counter.fetch_add(1, Ordering::SeqCst);
                async { Err("unavailable") }
            })
            .await
            .unwrap();
        assert_eq!(answer, Err("unavailable"));
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
    }
}
