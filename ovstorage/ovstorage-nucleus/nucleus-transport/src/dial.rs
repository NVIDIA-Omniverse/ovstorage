// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Nagle's algorithm can hold a WebSocket frame smaller than one TCP segment
//! while earlier data is unacknowledged. Every Nucleus WebSocket must dial
//! through this module so back-to-back requests avoid that extra round trip.

use tokio::net::TcpStream;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream, connect_async_with_config, tungstenite};

/// Opens a WebSocket with `TCP_NODELAY` enabled on the underlying socket.
///
/// The third argument to `connect_async_with_config(url, None, true)` sets
/// `TCP_NODELAY` before the TLS and WebSocket handshakes. The call otherwise
/// matches `connect_async(url)`. Both use
/// the default rustls connector with the same `SSL_CERT_FILE` and native-root
/// behavior covered by `tests/tls_trust_roots.rs`. This helper never logs the
/// URL because callers redact it before logging.
#[expect(
    clippy::disallowed_methods,
    reason = "the one dial site; the `true` sets TCP_NODELAY before the TLS and websocket handshakes"
)]
pub async fn websocket(
    url: &str,
) -> Result<WebSocketStream<MaybeTlsStream<TcpStream>>, tungstenite::Error> {
    let (ws, _response) = connect_async_with_config(url, None, true).await?;
    Ok(ws)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::net::TcpListener;
    use tokio::time::timeout;
    use tokio_tungstenite::{MaybeTlsStream, accept_async};

    use super::websocket;

    #[tokio::test]
    async fn plain_websocket_has_tcp_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            accept_async(tcp).await.unwrap()
        });

        let ws = timeout(Duration::from_secs(5), websocket(&format!("ws://{addr}")))
            .await
            .expect("WebSocket dial timed out")
            .unwrap();
        let _server_ws = server.await.unwrap();
        match ws.get_ref() {
            MaybeTlsStream::Plain(tcp) => assert!(tcp.nodelay().unwrap()),
            other => panic!("expected a plain stream, got {other:?}"),
        }
    }
}
