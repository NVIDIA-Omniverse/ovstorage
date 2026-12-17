// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Broker upload body selection after listener authentication.

use std::sync::Arc;

use async_trait::async_trait;
use ovstorage::{
    Body, BodyStream, CancellationToken, Layer, LayerHandle, LayerKindDescriptor, ListRequest,
    ListStream, Request, Result, WriteRequest, WriteResult,
};

/// Largest upload the broker dispatches as replayable [`Body::Bytes`].
pub(crate) const WRITE_STREAM_THRESHOLD: usize = 1024 * 1024;

/// Byte window for the gRPC bridge feeding one streamed write.
///
/// Each admitted frame stays charged until the bridge is pulled again after
/// yielding it. The producer can hold one more frame waiting for admission;
/// while it waits, HTTP/2 flow control holds back the client. On plugin-auth
/// listeners, body selection can retain up to [`WRITE_STREAM_THRESHOLD`] bytes
/// of earlier frames whose permits have already been released.
/// The window is at least one maximum decoded frame (8 MiB), so every legal
/// frame fits.
pub(crate) const WRITE_STREAM_WINDOW_BYTES: usize = 8 * 1024 * 1024;

const _: () = assert!(
    WRITE_STREAM_WINDOW_BYTES >= ovstorage_broker_protocol::BROKER_GRPC_MAX_DECODING_MESSAGE_SIZE
);

/// Discard spare capacity before retaining a chunk whose memory is budgeted
/// by payload length. A decoded frame can reuse a much larger allocation.
pub(crate) fn compact_write_chunk(chunk: Vec<u8>) -> Vec<u8> {
    chunk.into_boxed_slice().into_vec()
}

/// Disposition of one drained sub-threshold write chunk.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum ChunkDisposition {
    /// Empty frame: drop without retaining an allocation.
    Discard,
    /// Retain in the small-body buffer.
    Buffer,
    /// Crosses the streaming threshold: this frame seeds the streaming path.
    Overflow,
}

/// Classify a write chunk against the running buffered length.
pub(crate) fn classify_write_chunk(
    chunk_len: usize,
    buffered_len: usize,
    threshold: usize,
) -> ChunkDisposition {
    if chunk_len == 0 {
        return ChunkDisposition::Discard;
    }
    if buffered_len.saturating_add(chunk_len) > threshold {
        ChunkDisposition::Overflow
    } else {
        ChunkDisposition::Buffer
    }
}

/// Result of feeding one source chunk into [`WriteBodyAccumulator`].
pub(crate) enum AccumulateWriteChunk {
    /// Continue reading; the body remains at or below the byte threshold.
    Continue,
    /// The threshold was crossed. These chunks are the complete prefix to
    /// replay before the unread source tail: the buffered bytes as one chunk,
    /// when there are any, then the frame that crossed the threshold.
    Stream(Vec<Vec<u8>>),
}

/// Shared small-vs-streaming body-selection state machine.
///
/// The gRPC handler feeds it asynchronously after built-in preflight, while
/// the beneath-auth normalizer feeds it synchronously after a plugin delegates.
/// Threshold transitions, empty-chunk handling, prefix preservation, and final
/// byte assembly therefore have one implementation.
///
/// Sub-threshold frames are kept in one contiguous buffer of at most the
/// threshold, so a prefix sent as many tiny frames costs its bytes, not an
/// allocation per frame.
pub(crate) struct WriteBodyAccumulator {
    bytes: Vec<u8>,
    threshold: usize,
}

impl WriteBodyAccumulator {
    pub(crate) fn new(threshold: usize) -> Self {
        Self {
            bytes: Vec::new(),
            threshold,
        }
    }

    pub(crate) fn push(&mut self, chunk: Vec<u8>) -> AccumulateWriteChunk {
        match classify_write_chunk(chunk.len(), self.bytes.len(), self.threshold) {
            ChunkDisposition::Discard => AccumulateWriteChunk::Continue,
            ChunkDisposition::Buffer => {
                self.buffer(chunk);
                AccumulateWriteChunk::Continue
            }
            ChunkDisposition::Overflow => {
                let mut prefix = Vec::with_capacity(2);
                if !self.bytes.is_empty() {
                    // Window permits charge the prefix by length, so discard growth slack.
                    prefix.push(compact_write_chunk(std::mem::take(&mut self.bytes)));
                }
                prefix.push(compact_write_chunk(chunk));
                AccumulateWriteChunk::Stream(prefix)
            }
        }
    }

    /// Append a sub-threshold chunk. The first one is compacted; later
    /// ones are copied in, growing the buffer geometrically but never past
    /// the threshold, which the buffered length cannot exceed.
    fn buffer(&mut self, chunk: Vec<u8>) {
        if self.bytes.is_empty() {
            self.bytes = compact_write_chunk(chunk);
            return;
        }
        let needed = self.bytes.len() + chunk.len();
        if needed > self.bytes.capacity() {
            let target = needed
                .max(self.bytes.capacity().saturating_mul(2))
                .min(self.threshold);
            self.bytes.reserve_exact(target - self.bytes.len());
        }
        self.bytes.extend_from_slice(&chunk);
    }

    pub(crate) fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

/// Convert a pull-driven upload to replayable bytes when it ends below the
/// broker's threshold. Past the threshold, the buffered prefix (as one chunk)
/// and the frame that crossed it are chained back in front of the unread tail,
/// so large bodies stream with a bounded prefix.
pub(crate) fn normalize_post_auth_body(body: Body) -> Result<Body> {
    let Body::Stream(mut stream) = body else {
        return Ok(body);
    };

    let mut accumulator = WriteBodyAccumulator::new(WRITE_STREAM_THRESHOLD);
    while let Some(chunk) = stream.next_chunk() {
        let chunk = chunk?;
        match accumulator.push(chunk) {
            AccumulateWriteChunk::Continue => {}
            AccumulateWriteChunk::Stream(prefix) => {
                let chunks = prefix.into_iter().map(Ok).chain(stream);
                return Ok(Body::Stream(BodyStream::from_iter(chunks)));
            }
        }
    }
    Ok(Body::Bytes(accumulator.finish()))
}

/// Transparent broker-only layer immediately beneath a listener-auth wrapper.
/// The auth layer receives the lazy body first and can deny without pulling it;
/// only an authenticated delegation reaches this layer and applies the
/// broker's ordinary small-body selection policy.
struct PostAuthWriteNormalizer {
    inner: LayerHandle,
}

impl PostAuthWriteNormalizer {
    fn normalize_request(mut request: Request<WriteRequest>) -> Result<Request<WriteRequest>> {
        request.input.body = normalize_post_auth_body(request.input.body)?;
        Ok(request)
    }
}

#[async_trait]
impl Layer for PostAuthWriteNormalizer {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.inner.descriptor()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn owned_targets(&self) -> Vec<String> {
        self.inner.owned_targets()
    }

    fn list_kinds(&self, cx: &ovstorage::Extensions) -> Result<Vec<LayerKindDescriptor>> {
        self.inner.list_kinds(cx)
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        self.inner.list_stream(request, cancel).await
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.inner
            .write(Self::normalize_request(request)?, cancel)
            .await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        self.inner
            .write(Self::normalize_request(request)?, cancel)
            .await
    }
}

/// Place bounded body normalization beneath a listener-auth wrapper.
pub(crate) fn normalize_listener_auth_writes(inner: LayerHandle) -> LayerHandle {
    Arc::new(PostAuthWriteNormalizer { inner })
}

#[cfg(test)]
mod tests {
    use ovstorage::{Error, ErrorCode};

    use super::*;

    fn stream(chunks: Vec<Result<Vec<u8>>>) -> Body {
        Body::Stream(BodyStream::from_iter(chunks.into_iter()))
    }

    #[test]
    fn post_auth_normalization_preserves_small_and_large_body_contracts() {
        assert!(matches!(
            normalize_post_auth_body(stream(Vec::new())).unwrap(),
            Body::Bytes(bytes) if bytes.is_empty()
        ));
        assert!(matches!(
            normalize_post_auth_body(stream(vec![Ok(Vec::new()), Ok(vec![1, 2])])).unwrap(),
            Body::Bytes(bytes) if bytes == [1, 2]
        ));

        let prefix = vec![1; WRITE_STREAM_THRESHOLD];
        let Body::Stream(mut large) =
            normalize_post_auth_body(stream(vec![Ok(prefix.clone()), Ok(vec![2])])).unwrap()
        else {
            panic!("over-threshold body must remain a stream");
        };
        assert_eq!(large.next_chunk().unwrap().unwrap(), prefix);
        assert_eq!(large.next_chunk().unwrap().unwrap(), vec![2]);
        assert!(large.next_chunk().is_none());

        let error = Error::new(ErrorCode::Transient, "body failed");
        let normalized = normalize_post_auth_body(stream(vec![Err(error)])).unwrap_err();
        assert_eq!(normalized.code(), ErrorCode::Transient);
    }

    #[test]
    fn oversized_allocations_do_not_outlive_their_prefix_frames() {
        let mut accumulator = WriteBodyAccumulator::new(64);
        let mut first = Vec::with_capacity(4096);
        first.push(1);
        accumulator.push(first);
        assert_eq!(accumulator.bytes.capacity(), 1);

        let mut crossing = Vec::with_capacity(4096);
        crossing.resize(64, 2);
        let AccumulateWriteChunk::Stream(prefix) = accumulator.push(crossing) else {
            panic!("expected a streamed prefix");
        };
        assert_eq!(prefix, [vec![1], vec![2; 64]]);
        assert_eq!(prefix[1].capacity(), prefix[1].len());
    }

    #[test]
    fn streaming_prefix_has_no_spare_capacity() {
        let frame_len = WRITE_STREAM_THRESHOLD / 2;
        let mut accumulator = WriteBodyAccumulator::new(WRITE_STREAM_THRESHOLD);
        assert!(matches!(
            accumulator.push(vec![1; frame_len]),
            AccumulateWriteChunk::Continue
        ));
        assert!(matches!(
            accumulator.push(vec![2]),
            AccumulateWriteChunk::Continue
        ));
        assert!(accumulator.bytes.capacity() > accumulator.bytes.len());

        let AccumulateWriteChunk::Stream(prefix) = accumulator.push(vec![3; frame_len]) else {
            panic!("crossing the threshold must switch to streaming");
        };
        assert_eq!(prefix.len(), 2);
        assert_eq!(prefix[0].len(), frame_len + 1);
        assert_eq!(
            prefix[0].capacity(),
            prefix[0].len(),
            "the streaming window charges the prefix by length"
        );
        assert!(prefix[0][..frame_len].iter().all(|byte| *byte == 1));
        assert_eq!(prefix[0][frame_len], 2);
        assert_eq!(prefix[1], vec![3; frame_len]);
    }

    /// A prefix sent as one-byte frames is held in one buffer no larger than
    /// the threshold, not one allocation per frame, and still replays every
    /// byte in order.
    #[test]
    fn fragmented_prefix_is_held_in_one_threshold_sized_buffer() {
        const THRESHOLD: usize = 64 * 1024;
        let byte = |i: usize| (i % 251) as u8;

        let mut small = WriteBodyAccumulator::new(THRESHOLD);
        for i in 0..THRESHOLD {
            assert!(matches!(
                small.push(vec![byte(i)]),
                AccumulateWriteChunk::Continue
            ));
            assert!(
                small.bytes.capacity() <= THRESHOLD,
                "prefix capacity {} exceeds the threshold after {} frames",
                small.bytes.capacity(),
                i + 1
            );
        }
        let whole = small.finish();
        assert_eq!(whole.len(), THRESHOLD);
        assert!(whole.iter().enumerate().all(|(i, b)| *b == byte(i)));

        let mut large = WriteBodyAccumulator::new(THRESHOLD);
        for i in 0..THRESHOLD {
            assert!(matches!(
                large.push(vec![byte(i)]),
                AccumulateWriteChunk::Continue
            ));
        }
        let AccumulateWriteChunk::Stream(prefix) = large.push(vec![7, 7]) else {
            panic!("crossing the threshold must switch to streaming");
        };
        assert_eq!(prefix.len(), 2, "the buffered bytes and the crossing frame");
        assert_eq!(prefix[0].len(), THRESHOLD);
        assert!(prefix[0].iter().enumerate().all(|(i, b)| *b == byte(i)));
        assert_eq!(prefix[1], vec![7, 7]);

        let mut first = WriteBodyAccumulator::new(THRESHOLD);
        let AccumulateWriteChunk::Stream(prefix) = first.push(vec![1; THRESHOLD + 1]) else {
            panic!("a first frame past the threshold must stream");
        };
        assert_eq!(prefix, vec![vec![1; THRESHOLD + 1]]);
    }
}
