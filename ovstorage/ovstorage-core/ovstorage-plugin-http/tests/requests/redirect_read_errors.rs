// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A failed redirected read reports the origin's classification, not a
//! retryable placeholder, and a stale presign recovers within one attempt.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use futures::StreamExt as _;
use ovstorage_plugin::{
    BackendFactory, ConfigValue, ConnectionRequest, Error, ErrorCode, LayerConfig,
    LayerConnectionRequest, LayerHandle, ReadOptions, ReadRequest, ReadResult, Request,
    SecretBundle, WrapperFactory, address,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::TestLayerFactory;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const ROOT: &str = "test://redirect-read-errors/";
const OBJECT: &str = "test://redirect-read-errors/object";

/// One scripted answer: status line and body.
type Answer = (&'static str, String);

fn s3_error(status: &'static str, code: &str) -> Answer {
    (status, format!("<Error><Code>{code}</Code></Error>"))
}

/// An origin that answers its n-th GET with `answers[n]`, repeating the last
/// answer, and counts the GETs it served.
async fn scripted_origin(answers: Vec<Answer>) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let gets = Arc::new(AtomicUsize::new(0));
    let served = gets.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let answers = answers.clone();
            let served = served.clone();
            tokio::spawn(async move {
                loop {
                    let mut request = Vec::new();
                    let mut buffer = [0_u8; 1024];
                    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                        match socket.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(read) => request.extend_from_slice(&buffer[..read]),
                        }
                    }
                    let index = served.fetch_add(1, Ordering::SeqCst);
                    let (status, body) = &answers[index.min(answers.len() - 1)];
                    let response = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/xml\r\n\
                         Content-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (format!("http://127.0.0.1:{port}/"), gets)
}

/// Reads one request head from `socket`; `false` when the client closed it.
async fn read_request_head(socket: &mut tokio::net::TcpStream) -> bool {
    let mut request = Vec::new();
    let mut buffer = [0_u8; 1024];
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match socket.read(&mut buffer).await {
            Ok(0) | Err(_) => return false,
            Ok(read) => request.extend_from_slice(&buffer[..read]),
        }
    }
    true
}

/// An origin whose first GET sends 4 of 10 body bytes with an ETag and then
/// closes the connection, so the follower resumes. Every later GET is a 403
/// `AccessDenied`.
async fn interrupting_origin() -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let gets = Arc::new(AtomicUsize::new(0));
    let served = gets.clone();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let served = served.clone();
            tokio::spawn(async move {
                while read_request_head(&mut socket).await {
                    if served.fetch_add(1, Ordering::SeqCst) == 0 {
                        let head = "HTTP/1.1 200 OK\r\nETag: \"v1\"\r\n\
                                    Content-Length: 10\r\n\r\nabcd";
                        let _ = socket.write_all(head.as_bytes()).await;
                        return;
                    }
                    let body = "<Error><Code>AccessDenied</Code></Error>";
                    let response = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (format!("http://127.0.0.1:{port}/"), gets)
}

/// An origin that answers a 400 head promptly and then stalls its body.
async fn stalled_400_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                if read_request_head(&mut socket).await {
                    let head = "HTTP/1.1 400 Bad Request\r\nContent-Length: 100\r\n\r\n";
                    let _ = socket.write_all(head.as_bytes()).await;
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
            });
        }
    });
    format!("http://127.0.0.1:{port}/")
}

/// An origin whose first GET answers a 503 head and stalls its body, and
/// whose later GETs answer a complete 503 `SlowDown` document.
async fn stalled_then_slow_down_origin() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let gets = Arc::new(AtomicUsize::new(0));
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let gets = gets.clone();
            tokio::spawn(async move {
                while read_request_head(&mut socket).await {
                    if gets.fetch_add(1, Ordering::SeqCst) == 0 {
                        let head = "HTTP/1.1 503 Slow Down\r\nContent-Length: 100\r\n\r\n";
                        let _ = socket.write_all(head.as_bytes()).await;
                        tokio::time::sleep(Duration::from_secs(30)).await;
                        return;
                    }
                    let body = "<Error><Code>SlowDown</Code></Error>";
                    let response = format!(
                        "HTTP/1.1 503 Slow Down\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if socket.write_all(response.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    format!("http://127.0.0.1:{port}/")
}

async fn follower(redirect_base: &str) -> LayerHandle {
    follower_with_attempts(redirect_base, 1).await
}

async fn follower_with_attempts(redirect_base: &str, max_attempts: i64) -> LayerHandle {
    let backend = TestLayerFactory::default()
        .create_backend("backend", &LayerConfig::new(), None)
        .await
        .expect("create test backend");
    let config = LayerConfig::from([
        ("test_root".into(), ConfigValue::String(ROOT.into())),
        (
            "test_redirect_url".into(),
            ConfigValue::String(redirect_base.into()),
        ),
    ]);
    backend
        .add_connection(
            Request::new(LayerConnectionRequest {
                target: "backend".into(),
                connection: ConnectionRequest {
                    backend_kind: "test".into(),
                    config,
                    credentials: SecretBundle::default(),
                    persist: false,
                    display_name: None,
                },
            }),
            None,
        )
        .await
        .expect("connect test backend");
    let config = LayerConfig::from([("max_attempts".into(), ConfigValue::Int(max_attempts))]);
    RedirectFollowerWrapperFactory
        .create_wrapper("follower", &config, backend, None)
        .await
        .expect("create redirect follower")
}

async fn read_all(layer: &LayerHandle) -> Result<Vec<u8>, Error> {
    let request = Request::new(ReadRequest {
        address: address::parse(OBJECT).expect("valid test address"),
        options: ReadOptions::default(),
    });
    match layer.read(request, None).await? {
        ReadResult::Bytes { bytes, .. } => Ok(bytes),
        ReadResult::Stream { mut stream, .. } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk?);
            }
            Ok(bytes)
        }
        other => panic!("follower returned an unexpected read result: {other:?}"),
    }
}

#[tokio::test]
async fn a_persistent_403_surfaces_the_origin_code_after_one_reminted_resend() {
    let (base, gets) = scripted_origin(vec![s3_error("403 Forbidden", "AccessDenied")]).await;
    let error = read_all(&follower(&base).await)
        .await
        .expect_err("a denied object cannot be read");
    assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error:?}");
    assert_eq!(
        error.message(),
        "redirect read returned HTTP 403: AccessDenied"
    );
    // The re-minted redirect is resent within the single permitted attempt.
    assert_eq!(gets.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn a_stale_presign_recovers_within_a_single_attempt() {
    let (base, gets) = scripted_origin(vec![
        s3_error("403 Forbidden", "AccessDenied"),
        ("200 OK", "object bytes".into()),
    ])
    .await;
    let bytes = read_all(&follower(&base).await)
        .await
        .expect("a fresh presign reads the object");
    assert_eq!(bytes, b"object bytes");
    assert_eq!(gets.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn rejected_and_expired_credentials_are_distinct_terminal_errors() {
    for (answer, expected, expected_gets) in [
        (
            s3_error("403 Forbidden", "InvalidAccessKeyId"),
            ErrorCode::AuthRequired,
            2,
        ),
        (
            s3_error("400 Bad Request", "ExpiredToken"),
            ErrorCode::CredentialExpired,
            1,
        ),
        (
            s3_error("400 Bad Request", "InvalidArgument"),
            ErrorCode::InvalidArgument,
            1,
        ),
    ] {
        let (base, gets) = scripted_origin(vec![answer]).await;
        let error = read_all(&follower(&base).await)
            .await
            .expect_err("the origin refuses the read");
        assert_eq!(error.code(), expected, "{error:?}");
        assert!(!error.code().retryable(), "{error:?}");
        assert_eq!(gets.load(Ordering::SeqCst), expected_gets, "{error:?}");
    }
}

#[tokio::test]
async fn an_exhausted_retry_keeps_the_provider_code() {
    for (status, code) in [
        ("503 Slow Down", "SlowDown"),
        ("429 Too Many Requests", "Throttling"),
        ("500 Internal Server Error", "InternalError"),
    ] {
        let (base, gets) = scripted_origin(vec![s3_error(status, code)]).await;
        let error = read_all(&follower(&base).await)
            .await
            .expect_err("the origin keeps failing");
        assert_eq!(error.code(), ErrorCode::Transient, "{error:?}");
        assert!(error.code().retryable(), "{error:?}");
        let status_code = &status[..3];
        assert_eq!(
            error.message(),
            format!("redirect returned HTTP {status_code} (retryable): {code}")
        );
        assert_eq!(gets.load(Ordering::SeqCst), 1, "{error:?}");
    }
}

#[tokio::test]
async fn a_403_on_resume_surfaces_the_origin_code_after_one_reminted_resend() {
    let (base, gets) = interrupting_origin().await;
    let error = read_all(&follower(&base).await)
        .await
        .expect_err("the resume is denied");
    assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error:?}");
    assert_eq!(
        error.message(),
        "redirect read returned HTTP 403: AccessDenied"
    );
    // The first GET, the resume, and the resume's re-minted resend.
    assert_eq!(gets.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn a_400_whose_body_never_arrives_stays_retryable() {
    let error = read_all(&follower(&stalled_400_origin().await).await)
        .await
        .expect_err("the origin refuses the read");
    assert_eq!(error.code(), ErrorCode::Transient, "{error:?}");
    assert_eq!(
        error.message(),
        "redirect read returned HTTP 400: error body unavailable"
    );
}

#[tokio::test]
async fn only_the_last_retried_attempt_waits_for_its_error_body() {
    let layer = follower_with_attempts(&stalled_then_slow_down_origin().await, 2).await;
    let started = std::time::Instant::now();
    let error = read_all(&layer)
        .await
        .expect_err("the origin keeps failing");
    // The first attempt's stalled body is not read; the 2 s capture deadline
    // would otherwise apply before the retry.
    assert!(
        started.elapsed() < Duration::from_millis(1500),
        "{:?}",
        started.elapsed()
    );
    assert_eq!(error.code(), ErrorCode::Transient, "{error:?}");
    assert_eq!(
        error.message(),
        "redirect returned HTTP 503 (retryable): SlowDown"
    );
}
