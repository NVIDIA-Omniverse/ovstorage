// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A cancelled redirected read ends promptly while its origin stalls, both
//! before the response headers and after the first body byte.

use std::time::Duration;

use futures::StreamExt as _;
use ovstorage_plugin::{
    BackendFactory, CancellationToken, ConfigValue, ConnectionRequest, ErrorCode, LayerConfig,
    LayerConnectionRequest, LayerHandle, ReadOptions, ReadRequest, ReadResult, Request,
    SecretBundle, WrapperFactory, address,
};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::TestLayerFactory;
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
use tokio::net::TcpListener;

const ROOT: &str = "test://redirect-read-cancellation/";
const OBJECT: &str = "test://redirect-read-cancellation/object";
/// How long the origin stalls. Far longer than the cancellation budget, so a
/// read that waits for the origin fails the bound instead of passing late.
const STALL: Duration = Duration::from_secs(30);
const CANCEL_AFTER: Duration = Duration::from_millis(100);
const CANCEL_BUDGET: Duration = Duration::from_secs(5);

#[derive(Clone, Copy)]
enum Stall {
    BeforeHeaders,
    AfterFirstBodyByte,
}

/// An origin that accepts one GET, then stalls at `stall` for [`STALL`]. The
/// receiver fires when the client closes a stalled connection.
async fn stalling_origin(stall: Stall) -> (String, tokio::sync::mpsc::UnboundedReceiver<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let port = listener.local_addr().expect("local addr").port();
    let (closed_tx, closed) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = listener.accept().await {
            let closed_tx = closed_tx.clone();
            tokio::spawn(async move {
                let mut request = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !request.windows(4).any(|window| window == b"\r\n\r\n") {
                    match socket.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(read) => request.extend_from_slice(&buffer[..read]),
                    }
                }
                if let Stall::AfterFirstBodyByte = stall {
                    let head = b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\n\r\nx";
                    if socket.write_all(head).await.is_err() {
                        return;
                    }
                }
                // Stall; a read that returns end-of-file means the client
                // closed the connection.
                if let Ok(Ok(0)) = tokio::time::timeout(STALL, socket.read(&mut buffer)).await {
                    let _ = closed_tx.send(());
                }
            });
        }
    });
    (format!("http://127.0.0.1:{port}/"), closed)
}

async fn follower(redirect_base: &str) -> LayerHandle {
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
    let config = LayerConfig::from([("max_attempts".into(), ConfigValue::Int(1))]);
    RedirectFollowerWrapperFactory
        .create_wrapper("follower", &config, backend, None)
        .await
        .expect("create redirect follower")
}

fn read_request() -> Request<ReadRequest> {
    Request::new(ReadRequest {
        address: address::parse(OBJECT).expect("valid test address"),
        options: ReadOptions::default(),
    })
}

fn cancel_soon() -> CancellationToken {
    let cancel = CancellationToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(CANCEL_AFTER).await;
        trigger.cancel();
    });
    cancel
}

#[tokio::test]
async fn cancel_ends_a_read_whose_origin_stalls_before_headers() {
    let (origin, _closed) = stalling_origin(Stall::BeforeHeaders).await;
    let layer = follower(&origin).await;
    let read = layer.read(read_request(), Some(cancel_soon()));
    let error = match tokio::time::timeout(CANCEL_BUDGET, read)
        .await
        .expect("a cancelled read must not wait for the stalled origin")
    {
        Ok(_) => panic!("a cancelled read must not succeed"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
}

#[tokio::test]
async fn cancel_ends_a_read_stream_whose_origin_stalls_mid_body() {
    let (origin, mut closed) = stalling_origin(Stall::AfterFirstBodyByte).await;
    let layer = follower(&origin).await;
    let cancel = CancellationToken::new();
    let ReadResult::Stream { mut stream, .. } = layer
        .read(read_request(), Some(cancel.clone()))
        .await
        .expect("headers arrive before the stall")
    else {
        panic!("a followed read returns a stream");
    };
    let first = stream
        .next()
        .await
        .expect("first chunk")
        .expect("first byte");
    assert_eq!(&first[..], b"x");
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(CANCEL_AFTER).await;
        trigger.cancel();
    });
    let item = tokio::time::timeout(CANCEL_BUDGET, stream.next())
        .await
        .expect("a cancelled stream must not wait for the stalled origin");
    let error = item
        .expect("a cancelled stream reports why it ended")
        .expect_err("a cancelled stream must not yield more bytes");
    assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
    // The caller still holds the stream, yet the stalled transfer is closed.
    tokio::time::timeout(CANCEL_BUDGET, closed.recv())
        .await
        .expect("a cancelled stream must close its stalled connection")
        .expect("origin reports the close");
    assert!(stream.next().await.is_none(), "cancellation is terminal");
}
