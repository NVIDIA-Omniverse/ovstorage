// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::*;
use ovstorage_layer::io_error;

pub(crate) fn read_bytes_max_bytes_error(cap: u64) -> Error {
    ovstorage_layer::read_bytes_max_bytes_error(cap)
}

fn read_stream_max_bytes_error(cap: u64) -> Error {
    Error::new(
        ErrorCode::ReadCapExceeded,
        format!("read_stream exceeded max_bytes cap of {cap} bytes"),
    )
    .with_next_action(
        "Increase ReadOptions::max_bytes or narrow the read range \
         via ReadOptions::range.",
    )
}

pub(crate) fn ensure_read_bytes_within_max_bytes(len: usize, max_bytes: Option<u64>) -> Result<()> {
    if let Some(cap) = max_bytes
        && (len as u64) > cap
    {
        return Err(read_bytes_max_bytes_error(cap));
    }
    Ok(())
}

pub(crate) async fn read_capped_to_end<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    cap: u64,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt as _;
    let mut reader = reader.take(cap.saturating_add(1));
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes).await.map_err(io_error)?;
    ensure_read_bytes_within_max_bytes(bytes.len(), Some(cap))?;
    Ok(bytes)
}

/// FileBackend returns an unbounded whole-object delegate. Bound consumption at
/// the source when capped, mirroring the Python binding's LocalDelegate arm.
/// Check the bytes read rather than info.size: stale metadata can overstate or
/// understate the file size, and missing metadata must also respect the cap.
/// Returns `Cancelled` if the token fires before or during the file read.
pub(crate) async fn read_local_delegate_bytes(
    path: &std::path::Path,
    max_bytes: Option<u64>,
    cancel: Option<&CancellationToken>,
) -> Result<Vec<u8>> {
    let read = async {
        match max_bytes {
            None => tokio::fs::read(path).await.map_err(io_error),
            Some(cap) => {
                read_capped_to_end(tokio::fs::File::open(path).await.map_err(io_error)?, cap).await
            }
        }
    };
    match cancel {
        Some(cancel) => tokio::select! {
            biased;
            () = cancel.cancelled() => Err(Error::new(ErrorCode::Cancelled, "read_bytes cancelled")),
            result = read => result,
        },
        None => read.await,
    }
}

fn cap_read_stream(inner: ReadStream, cap: u64) -> ReadStream {
    use futures::StreamExt;
    Box::pin(
        futures::stream::unfold(
            (inner, 0u64, false),
            move |(mut inner, mut total, done)| async move {
                if done {
                    return None;
                }
                let chunk_res = inner.next().await?;
                match chunk_res {
                    Ok(chunk) => {
                        total = total.saturating_add(chunk.len() as u64);
                        if total > cap {
                            Some((Err(read_stream_max_bytes_error(cap)), (inner, total, true)))
                        } else {
                            Some((Ok(chunk), (inner, total, false)))
                        }
                    }
                    Err(error) => Some((Err(error), (inner, total, true))),
                }
            },
        )
        .fuse(),
    )
}

pub(crate) fn maybe_cap_read_stream(stream: ReadStream, max_bytes: Option<u64>) -> ReadStream {
    match max_bytes {
        Some(cap) => cap_read_stream(stream, cap),
        None => stream,
    }
}

pub(crate) fn cancel_read_stream(
    stream: ReadStream,
    cancel: Option<CancellationToken>,
) -> ReadStream {
    use futures::StreamExt as _;
    let Some(cancel) = cancel else {
        return stream;
    };
    Box::pin(
        futures::stream::unfold((Some(stream), cancel), |(inner, cancel)| async move {
            let mut inner = inner?;
            tokio::select! {
                biased;
                _ = cancel.cancelled() => Some((
                    Err(Error::new(ErrorCode::Cancelled, "read_stream cancelled")),
                    (None, cancel),
                )),
                next = inner.next() => next.map(|item| {
                    let terminal = matches!(&item, Err(error) if error.code() == ErrorCode::Cancelled);
                    (item, (if terminal { None } else { Some(inner) }, cancel))
                }),
            }
        })
        .fuse(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::StreamExt as _;
    use std::pin::Pin;
    use std::sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    };
    use std::task::{Context, Poll};
    use tokio::io::{AsyncRead, ReadBuf};

    struct CountingReader<R> {
        inner: R,
        consumed: Arc<AtomicU64>,
    }

    impl<R: AsyncRead + Unpin> AsyncRead for CountingReader<R> {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            let before = buf.filled().len();
            let result = Pin::new(&mut self.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &result {
                self.consumed
                    .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
            }
            result
        }
    }

    #[tokio::test]
    async fn read_capped_to_end_pulls_at_most_cap_plus_one_from_an_unbounded_source() {
        let consumed = Arc::new(AtomicU64::new(0));
        let reader = CountingReader {
            inner: tokio::io::repeat(b'x'),
            consumed: Arc::clone(&consumed),
        };
        let error = read_capped_to_end(reader, 16).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
        assert!(error.message().contains("max_bytes"));
        assert_eq!(consumed.load(Ordering::Relaxed), 17);
    }

    #[test]
    fn read_bytes_limit_accepts_under_cap_and_unbounded() {
        ensure_read_bytes_within_max_bytes(4, Some(4)).unwrap();
        ensure_read_bytes_within_max_bytes(100_000, None).unwrap();
    }

    #[test]
    fn read_bytes_limit_rejects_over_cap() {
        let error = ensure_read_bytes_within_max_bytes(4, Some(3)).unwrap_err();
        assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
        assert!(!error.code().retryable());
        assert!(error.message().contains("max_bytes"));
        assert!(error.next_action().is_some());
    }

    #[tokio::test]
    async fn capped_read_consumes_only_cap_plus_one() {
        for cap in [0, 3] {
            let mut reader = &b"abcdefgh"[..];
            let error = read_capped_to_end(&mut reader, cap).await.unwrap_err();
            assert_eq!(reader, &b"abcdefgh"[(cap + 1) as usize..]);
            let expected = read_bytes_max_bytes_error(cap);
            assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
            assert_eq!(error.message(), expected.message());
            assert_eq!(error.next_action(), expected.next_action());
        }
    }

    #[tokio::test]
    async fn capped_read_accepts_empty_exact_and_saturating_caps() {
        assert!(read_capped_to_end(&b""[..], 0).await.unwrap().is_empty());
        for cap in [4, 5, u64::MAX] {
            let consumed = Arc::new(AtomicU64::new(0));
            let reader = CountingReader {
                inner: &b"abcd"[..],
                consumed: Arc::clone(&consumed),
            };
            assert_eq!(read_capped_to_end(reader, cap).await.unwrap(), b"abcd");
            assert_eq!(consumed.load(Ordering::Relaxed), 4);
        }
    }

    #[tokio::test]
    async fn local_delegate_read_handles_capped_and_uncapped_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delegate");
        tokio::fs::write(&path, b"abcd").await.unwrap();
        for cap in [None, Some(4), Some(u64::MAX)] {
            assert_eq!(
                read_local_delegate_bytes(&path, cap, None).await.unwrap(),
                b"abcd"
            );
        }
        let error = read_local_delegate_bytes(&path, Some(3), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
        tokio::fs::write(&path, b"").await.unwrap();
        assert!(
            read_local_delegate_bytes(&path, Some(0), None)
                .await
                .unwrap()
                .is_empty()
        );
    }

    #[tokio::test]
    async fn local_delegate_read_honours_cancellation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("delegate");
        tokio::fs::write(&path, b"abcd").await.unwrap();
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let active = CancellationToken::new();
        for max_bytes in [None, Some(4)] {
            let error = read_local_delegate_bytes(&path, max_bytes, Some(&cancelled))
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::Cancelled);
            assert_eq!(
                read_local_delegate_bytes(&path, max_bytes, Some(&active))
                    .await
                    .unwrap(),
                b"abcd"
            );
        }
    }

    #[tokio::test]
    async fn read_stream_limit_emits_error_after_cap() {
        let stream: ReadStream = Box::pin(futures::stream::iter([
            Ok(bytes::Bytes::from_static(b"ab")),
            Ok(bytes::Bytes::from_static(b"cd")),
        ]));
        let mut stream = maybe_cap_read_stream(stream, Some(3));
        assert_eq!(stream.next().await.unwrap().unwrap(), b"ab"[..]);
        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
        assert!(!error.code().retryable());
        assert!(stream.next().await.is_none());
    }

    // `unfold` panics if polled after returning `None`. Fusing the capped
    // stream keeps it terminal after both clean EOF and a cap error, even
    // without a cancellation wrapper. Poll twice past each end to lock that in.
    #[tokio::test]
    async fn capped_poll_after_end_is_none_not_panic() {
        let stream: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from_static(
            b"ab",
        ))]));
        let mut stream = maybe_cap_read_stream(stream, Some(8));
        assert_eq!(stream.next().await.unwrap().unwrap(), b"ab"[..]);
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());

        let stream: ReadStream = Box::pin(futures::stream::iter([
            Ok(bytes::Bytes::from_static(b"ab")),
            Ok(bytes::Bytes::from_static(b"cd")),
        ]));
        let mut stream = maybe_cap_read_stream(stream, Some(3));
        assert_eq!(stream.next().await.unwrap().unwrap(), b"ab"[..]);
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::ReadCapExceeded
        );
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn cancellation_precedes_ready_chunk_and_cap_error() {
        let stream: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from_static(
            b"ab",
        ))]));
        let cancel = CancellationToken::new();
        let mut stream =
            cancel_read_stream(maybe_cap_read_stream(stream, Some(1)), Some(cancel.clone()));
        cancel.cancel();
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::Cancelled
        );
        assert!(stream.next().await.is_none());
    }

    #[tokio::test]
    async fn inner_cancellation_remains_terminal() {
        let stream: ReadStream = Box::pin(futures::stream::iter([
            Err(Error::new(ErrorCode::Cancelled, "source cancelled")),
            Ok(bytes::Bytes::from_static(b"unreachable")),
        ]));
        let mut stream = cancel_read_stream(stream, Some(CancellationToken::new()));
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::Cancelled
        );
        assert!(stream.next().await.is_none());
    }

    // The wrapper is built on `unfold`, which panics if polled after it returns
    // `None`. Fusing it keeps the sibling `CancelListStream` contract: a
    // terminal stream yields `None` forever. Poll twice past the end on both the
    // clean-EOF and post-cancellation paths to lock that in.
    #[tokio::test]
    async fn poll_after_end_is_none_not_panic() {
        let stream: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from_static(
            b"ab",
        ))]));
        let cancel = CancellationToken::new();
        let mut stream = cancel_read_stream(stream, Some(cancel.clone()));
        assert_eq!(stream.next().await.unwrap().unwrap(), b"ab".as_ref());
        assert!(stream.next().await.is_none());
        cancel.cancel();
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());

        let stream: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from_static(
            b"ab",
        ))]));
        let cancel = CancellationToken::new();
        let mut stream = cancel_read_stream(stream, Some(cancel.clone()));
        cancel.cancel();
        assert_eq!(
            stream.next().await.unwrap().unwrap_err().code(),
            ErrorCode::Cancelled
        );
        assert!(stream.next().await.is_none());
        assert!(stream.next().await.is_none());
    }
}
