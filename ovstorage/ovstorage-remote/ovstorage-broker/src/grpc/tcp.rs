// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use futures::TryStreamExt as _;
use tokio::net::{TcpListener, TcpStream};
use tokio_stream::wrappers::TcpListenerStream;

pub(super) fn incoming(
    listener: TcpListener,
) -> impl futures_core::Stream<Item = std::io::Result<TcpStream>> {
    // serve_with_incoming_shutdown ignores the Server builder's TCP options.
    // Configure each accepted socket before tonic handles HTTP/2 or TLS so
    // small trailing frames are sent without waiting for a delayed ACK.
    TcpListenerStream::new(listener).and_then(|stream| async move {
        stream.set_nodelay(true)?;
        Ok(stream)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt as _;

    #[tokio::test]
    async fn accepted_sockets_have_tcp_nodelay() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let incoming = incoming(listener);
        futures::pin_mut!(incoming);

        for _ in 0..3 {
            let _client = TcpStream::connect(address).await.unwrap();
            let accepted = tokio::time::timeout(std::time::Duration::from_secs(5), incoming.next())
                .await
                .expect("accept completes")
                .expect("listener remains open")
                .expect("accept succeeds");
            assert!(accepted.nodelay().unwrap());
        }
    }
}
