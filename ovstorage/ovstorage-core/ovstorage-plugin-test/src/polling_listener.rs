// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A loopback TCP listener whose accept loop can stop, for hand-written
//! test fixtures that serve requests on a std thread.
//!
//! A fixture's accept loop has to notice its stop signal, so the listener is
//! non-blocking and the loop polls. An accepted socket inherits the
//! listener's `O_NONBLOCK` on macOS and the other BSD-derived kernels, and on
//! Windows, but not on Linux. A fixture that reads such a socket with
//! blocking-style code gets `WouldBlock` before the client's bytes arrive,
//! drops the request and closes the socket with the request unread; the
//! client reports a connection reset, an incomplete message, or "error
//! sending request", and only off Linux. [`PollingListener`] returns every
//! accepted stream in blocking mode on every platform, so fixtures cannot
//! depend on the host's inheritance rule. The workspace `clippy.toml`
//! disallows `set_nonblocking` on std listeners everywhere else, so a new
//! fixture reaches this type instead of the raw call.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::thread;
use std::time::Duration;

/// How long [`PollingListener::accept_while`] sleeps between polls.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// A non-blocking std listener that hands out blocking streams.
#[derive(Debug)]
pub struct PollingListener {
    listener: TcpListener,
}

impl PollingListener {
    /// Bind an ephemeral port on `127.0.0.1`.
    pub fn bind_loopback() -> io::Result<Self> {
        Self::bind((Ipv4Addr::LOCALHOST, 0))
    }

    /// Bind `addr`.
    pub fn bind(addr: impl ToSocketAddrs) -> io::Result<Self> {
        Self::from_listener(TcpListener::bind(addr)?)
    }

    /// Take over a listener the caller bound, for example one that served a
    /// first connection in blocking mode before the fixture needed to stop.
    pub fn from_listener(listener: TcpListener) -> io::Result<Self> {
        #[expect(
            clippy::disallowed_methods,
            reason = "this type is the place that sets a std listener non-blocking; \
                      every stream it accepts is set back to blocking"
        )]
        listener.set_nonblocking(true)?;
        Ok(Self { listener })
    }

    /// The bound address.
    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.listener.local_addr()
    }

    /// Accept one connection if one is queued, without waiting.
    ///
    /// Returns `Ok(None)` when no connection is queued, or when the peer gave
    /// up before it was accepted (`ConnectionAborted`, which macOS reports for
    /// a connection reset while it sat in the accept queue): neither is a
    /// fixture failure, and the caller polls again. The returned stream is
    /// in blocking mode.
    pub fn try_accept(&self) -> io::Result<Option<(TcpStream, SocketAddr)>> {
        match self.listener.accept() {
            Ok((stream, peer)) => {
                stream.set_nonblocking(false)?;
                Ok(Some((stream, peer)))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::Interrupted
                        | io::ErrorKind::ConnectionAborted
                ) =>
            {
                Ok(None)
            }
            Err(error) => Err(error),
        }
    }

    /// Wait for the next connection while `keep_going` returns `true`.
    ///
    /// `keep_going` is checked before every poll, so a fixture's stop flag
    /// ends the wait within one poll interval. Returns `Ok(None)` once
    /// `keep_going` returns `false`, and `Err` only for an accept failure
    /// that polling again cannot cure. The returned stream is in blocking
    /// mode.
    pub fn accept_while(
        &self,
        mut keep_going: impl FnMut() -> bool,
    ) -> io::Result<Option<(TcpStream, SocketAddr)>> {
        while keep_going() {
            if let Some(accepted) = self.try_accept()? {
                return Ok(Some(accepted));
            }
            thread::sleep(POLL_INTERVAL);
        }
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;
    use std::time::Instant;

    /// A read on an accepted stream whose client never writes waits out the
    /// read timeout. A non-blocking stream would fail the read at once with
    /// `WouldBlock`, so the elapsed time tells the two apart without relying
    /// on the order in which the client's bytes and the read happen.
    #[test]
    fn an_accepted_stream_waits_out_its_read_timeout() {
        const READ_TIMEOUT: Duration = Duration::from_millis(300);
        let listener = PollingListener::bind_loopback().expect("bind");
        let addr = listener.local_addr().expect("addr");
        // The client stays connected and silent until the read has ended.
        let client = TcpStream::connect(addr).expect("connect");
        let (mut stream, _) = listener
            .accept_while(|| true)
            .expect("accept")
            .expect("a connection");
        stream
            .set_read_timeout(Some(READ_TIMEOUT))
            .expect("read timeout");
        let started = Instant::now();
        let error = stream
            .read(&mut [0_u8; 4])
            .expect_err("a silent client yields no bytes");
        let waited = started.elapsed();
        assert!(
            matches!(
                error.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
            "unexpected read error: {error}"
        );
        assert!(
            waited >= READ_TIMEOUT / 2,
            "the read returned after {waited:?}, before its {READ_TIMEOUT:?} timeout: \
             the accepted stream is non-blocking"
        );
        drop(client);
    }

    #[test]
    fn accept_while_returns_none_once_told_to_stop() {
        let listener = PollingListener::bind_loopback().expect("bind");
        let deadline = Instant::now() + Duration::from_millis(50);
        let accepted = listener
            .accept_while(|| Instant::now() < deadline)
            .expect("no accept error");
        assert!(accepted.is_none());
    }
}
