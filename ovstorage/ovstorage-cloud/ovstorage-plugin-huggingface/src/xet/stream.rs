// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The bridge between a write's body stream and hf-xet's streaming upload,
//! and the bounded read-ahead a repository write takes of a stream before
//! it decides how the stream is written.
//!
//! A `BodyStream` is a blocking iterator and hf-xet's `write` is a future
//! that must be polled inside the session's runtime, so two parties share
//! the work. The puller is one blocking-pool task per streamed write: it
//! owns the stream, is the only caller of `next_chunk`, and never runs on a
//! runtime worker, since a source that needs that worker to produce its next
//! chunk would otherwise wait on itself. The feeder is the write's own
//! future: it owns the hf-xet stream handle and is the only caller of
//! `write`, `finish` and `abort`.
//!
//! A read-ahead ([`pull_prefix`]) is a third party that owns the stream
//! before either: one blocking-pool task that pulls until the stream ends or
//! has outrun a limit, and then hands the stream back inside [`Pulled`] with
//! the chunks it took. The stream has one owner at a time. Nothing pulls it
//! between the read-ahead and the upload, the chunks pulled ahead are fed to
//! hf-xet first and in order, and only then does the puller start, so no
//! chunk is lost or reordered and the chunks pulled ahead never sit beside
//! the bridge's own.
//!
//! A bounded channel of [`STREAM_CHANNEL_CAPACITY`] chunks joins them, so
//! the bridge holds at most that many chunks plus one in the puller's hand
//! and one inside `write`. Every stream ends with an explicit item: the end
//! marker when the source is exhausted, the source's error when it yields
//! one. A channel that closes without either is a failure, never the end of
//! the stream.
//!
//! hf-xet takes a chunk only when its upload window has room, so a pending
//! `write` is the back-pressure that stops the puller. Cancellation is
//! honoured while the feeder waits for a chunk, while `write` or `finish` is
//! pending, and once more between the stream's end and `finish`. A pending
//! hf-xet call is never dropped: a cancel aborts the stream handle, which
//! makes hf-xet end the call, and the same future is awaited to that end.
//! After any failure the handle is aborted and never used again, and the
//! receiver is dropped, so the puller's next send fails and it drops the
//! stream. A source blocked inside `next_chunk` cannot be pre-empted: its
//! puller leaves when the source returns.

use std::future::Future;

use ovstorage_plugin::*;
use tokio::sync::mpsc;
use xet::XetError;
use xet::xet_session::{Sha256Policy, XetFileMetadata, XetStreamUpload, XetUploadCommit};

/// How many chunks wait between the puller and the feeder.
pub(super) const STREAM_CHANNEL_CAPACITY: usize = 2;

/// What the puller hands the feeder.
enum StreamItem {
    /// The next chunk of the stream, in order.
    Chunk(Vec<u8>),
    /// The source is exhausted: every chunk before this one is the whole stream.
    End,
    /// The source yielded this error; nothing follows it.
    Failed(Error),
}

/// Why a streamed ingestion stopped before `finish` reported the file.
pub(super) enum StreamFailure {
    /// The caller's stream yielded this error; returned as it is.
    Source(Error),
    /// The caller cancelled before the stream's end was reported.
    Cancelled,
    /// The channel closed without the end marker: the puller died.
    Truncated,
    /// hf-xet failed `upload_stream`, a `write` or `finish`.
    Xet(XetError),
}

/// A stream hf-xet has taken to its end.
pub(super) struct Ingested {
    /// The stream's handle, kept until the commit has landed.
    pub(super) upload: XetStreamUpload,
    /// What `finish` reported: the file's xet hash, its size and, when
    /// asked for, its SHA-256.
    pub(super) metadata: XetFileMetadata,
    /// Bytes handed to `write`.
    pub(super) fed: u64,
}

/// What a bounded read-ahead of a stream found.
pub(crate) enum Prefix {
    /// The stream ended within the limit: its whole content, in order,
    /// empty chunks dropped and short ones joined.
    Whole(Vec<Vec<u8>>),
    /// The stream outran the limit.
    Outran(Pulled),
}

/// A stream whose leading chunks were pulled ahead of its upload: their
/// bytes, in order, in non-empty buffers, and the stream positioned after
/// them.
pub(crate) struct Pulled {
    head: Vec<Vec<u8>>,
    rest: BodyStream,
}

impl Pulled {
    /// The bytes pulled so far.
    pub(crate) fn head_len(&self) -> u64 {
        self.head.iter().map(|buffer| buffer.len() as u64).sum()
    }

    /// The first `count` bytes pulled, fewer when fewer were pulled.
    pub(crate) fn leading(&self, count: usize) -> Vec<u8> {
        let mut leading = Vec::with_capacity(count);
        for buffer in &self.head {
            let want = count - leading.len();
            if want == 0 {
                break;
            }
            leading.extend_from_slice(&buffer[..buffer.len().min(want)]);
        }
        leading
    }

    /// The chunks pulled ahead, in order, and the stream after them.
    pub(super) fn into_parts(self) -> (Vec<Vec<u8>>, BodyStream) {
        (self.head, self.rest)
    }
}

/// A chunk shorter than this joins the buffer before it in a read-ahead,
/// while that buffer is shorter than this too: 64 KiB.
const PREFIX_JOIN_BYTES: usize = 64 * 1024;

/// Spare capacity a held buffer may keep: below this a trim is not worth
/// its copy. 4 KiB.
const PREFIX_SLACK_BYTES: usize = 4 * 1024;

/// What a read-ahead holds, in the order it was pulled.
#[derive(Default)]
struct Held {
    buffers: Vec<Vec<u8>>,
}

impl Held {
    /// Keep `chunk`. A short chunk joins a short buffer before it, so a
    /// source of tiny chunks costs a bounded number of buffers; the buffer
    /// before a new one is closed, since nothing more will join it. A chunk
    /// of the join size or more is kept as it arrived, and none is split.
    fn hold(&mut self, chunk: Vec<u8>) {
        match self.buffers.last_mut() {
            Some(last) if last.len() < PREFIX_JOIN_BYTES && chunk.len() < PREFIX_JOIN_BYTES => {
                last.extend_from_slice(&chunk);
            }
            last => {
                if let Some(last) = last {
                    close(last);
                }
                self.buffers.push(chunk);
            }
        }
    }

    /// The buffers, the last one closed like the others.
    fn into_buffers(mut self) -> Vec<Vec<u8>> {
        if let Some(last) = self.buffers.last_mut() {
            close(last);
        }
        self.buffers
    }
}

/// Give back the spare capacity of a buffer nothing more will join. A
/// buffer shorter than twice the join size gives back spare capacity above
/// the slack: it was joined into, or it arrived short in a larger
/// allocation. A longer one is left as its source allocated it, so a large
/// chunk is never copied.
fn close(buffer: &mut Vec<u8>) {
    if buffer.len() < 2 * PREFIX_JOIN_BYTES && buffer.capacity() - buffer.len() > PREFIX_SLACK_BYTES
    {
        buffer.shrink_to_fit();
    }
}

/// Pull `stream` on the blocking pool until it ends or more than `limit`
/// bytes have been pulled, and hand it back. A source error is returned as
/// the source gave it; a reader that dies without answering is `Internal`.
/// A waiter that goes ends the read-ahead: the reader stops before its next
/// pull, or after the one it is inside, and drops the stream.
pub(crate) async fn pull_prefix(stream: BodyStream, limit: usize) -> Result<Prefix> {
    let (tx, rx) = tokio::sync::oneshot::channel();
    // Detached: the reader ends by itself on every path `read_ahead` takes.
    drop(tokio::task::spawn_blocking(move || {
        if let Some(outcome) = read_ahead(stream, limit, || tx.is_closed()) {
            // A waiter that went during the last pull refuses the outcome,
            // which then drops here.
            let _ = tx.send(outcome);
        }
    }));
    rx.await.unwrap_or_else(|_| {
        Err(Error::new(
            ErrorCode::Internal,
            "the write's stream ended without its end marker",
        ))
    })
}

/// The read-ahead itself; `None` when `abandoned` reported the waiter gone
/// between two pulls. The stream is small exactly when its length is at
/// most `limit`: the pull goes on while the bytes pulled do not exceed the
/// limit, so a stream of exactly `limit` bytes is asked once more and
/// answers its end. An empty chunk counts for nothing and is not kept. A
/// stream that ends or fails is dropped here, on the reading thread, and is
/// not pulled again.
fn read_ahead(
    mut stream: BodyStream,
    limit: usize,
    abandoned: impl Fn() -> bool,
) -> Option<Result<Prefix>> {
    let mut head = Held::default();
    let mut pulled = 0usize;
    loop {
        if abandoned() {
            return None;
        }
        match stream.next_chunk() {
            None => return Some(Ok(Prefix::Whole(head.into_buffers()))),
            Some(Err(error)) => return Some(Err(error)),
            Some(Ok(chunk)) => {
                if chunk.is_empty() {
                    continue;
                }
                pulled = pulled.saturating_add(chunk.len());
                head.hold(chunk);
                if pulled > limit {
                    return Some(Ok(Prefix::Outran(Pulled {
                        head: head.into_buffers(),
                        rest: stream,
                    })));
                }
            }
        }
    }
}

/// Feed `head`, then `stream`, to a streaming upload on `commit` under
/// `policy` and finish it. The upload is opened before anything is fed, so
/// no chunk is pulled unless hf-xet accepted the stream. `head` holds the
/// chunks a read-ahead pulled: they go first, in the order they were pulled,
/// and the puller starts only once the last of them is fed, so the stream is
/// not pulled meanwhile. The chunks the puller pulls go to hf-xet as they
/// are, neither coalesced nor split, and an empty chunk is skipped, so a
/// stream of no bytes makes no `write`, for which hf-xet reports no real
/// digest. The first failure ends the feed: the handle is aborted, the
/// receiver dropped, and nothing more is asked of either.
pub(super) async fn ingest(
    commit: &XetUploadCommit,
    policy: Sha256Policy,
    head: Vec<Vec<u8>>,
    stream: BodyStream,
    cancel: Option<&CancellationToken>,
) -> std::result::Result<Ingested, StreamFailure> {
    let upload = commit
        .upload_stream(None, policy)
        .await
        .map_err(StreamFailure::Xet)?;
    let mut fed: u64 = 0;
    for chunk in head {
        if cancel.is_some_and(|token| token.is_cancelled()) {
            upload.abort();
            return Err(StreamFailure::Cancelled);
        }
        fed += chunk.len() as u64;
        if let Err(failure) = settle(&upload, cancel, upload.write(chunk)).await {
            upload.abort();
            return Err(failure);
        }
    }
    let (mut rx, puller) = spawn_puller(stream);
    // Detached: the puller ends by itself on every path `pull` takes.
    drop(puller);
    let fed_all = async {
        loop {
            // Waiting for a chunk is raced against cancellation: `recv` is cancel-safe.
            let item = race_cancel(cancel, async { Ok::<_, Error>(rx.recv().await) })
                .await
                .map_err(|_| StreamFailure::Cancelled)?;
            match item {
                Some(StreamItem::Chunk(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    fed += chunk.len() as u64;
                    settle(&upload, cancel, upload.write(chunk)).await?;
                }
                Some(StreamItem::End) => break,
                Some(StreamItem::Failed(error)) => return Err(StreamFailure::Source(error)),
                None => return Err(StreamFailure::Truncated),
            }
        }
        if cancel.is_some_and(|token| token.is_cancelled()) {
            return Err(StreamFailure::Cancelled);
        }
        settle(&upload, cancel, upload.finish()).await
    }
    .await;
    // On every path: the puller's next send fails and it drops the stream.
    drop(rx);
    match fed_all {
        Ok(metadata) => Ok(Ingested {
            upload,
            metadata,
            fed,
        }),
        Err(failure) => {
            upload.abort();
            Err(failure)
        }
    }
}

/// Await one hf-xet call on `upload` to its end. A cancel that fires while
/// the call is pending aborts the stream, which makes hf-xet end the call,
/// and the same future is still awaited: it is never dropped. A call that
/// has already finished is taken as it is, so a cancel never discards a
/// real hf-xet answer.
async fn settle<T>(
    upload: &XetStreamUpload,
    cancel: Option<&CancellationToken>,
    call: impl Future<Output = std::result::Result<T, XetError>>,
) -> std::result::Result<T, StreamFailure> {
    tokio::pin!(call);
    let Some(token) = cancel else {
        return call.await.map_err(StreamFailure::Xet);
    };
    tokio::select! {
        biased;
        result = &mut call => result.map_err(StreamFailure::Xet),
        () = token.cancelled() => {
            upload.abort();
            // The aborted call's own answer says nothing the cancel does not.
            let _ = call.await;
            Err(StreamFailure::Cancelled)
        }
    }
}

/// Start the puller for `stream` on the blocking pool and answer the
/// channel it feeds, the only one a bridge has, with the puller's task.
fn spawn_puller(stream: BodyStream) -> (mpsc::Receiver<StreamItem>, tokio::task::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel(STREAM_CHANNEL_CAPACITY);
    let puller = tokio::task::spawn_blocking(move || pull(stream, tx));
    (rx, puller)
}

/// Pull `stream` to its end into `tx`, one chunk at a time, blocking while
/// the channel is full. The last item sent is the end marker or the source's
/// error, and the stream is not pulled after either. A receiver that is gone
/// ends the pull: one seen between pulls costs no further pull, one that
/// goes while the source is producing costs the chunk it produced. The
/// stream is dropped here, on the pulling thread.
fn pull(mut stream: BodyStream, tx: mpsc::Sender<StreamItem>) {
    loop {
        if tx.is_closed() {
            break;
        }
        let item = match stream.next_chunk() {
            Some(Ok(chunk)) => StreamItem::Chunk(chunk),
            Some(Err(error)) => StreamItem::Failed(error),
            None => StreamItem::End,
        };
        let last = !matches!(item, StreamItem::Chunk(_));
        if tx.blocking_send(item).is_err() || last {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use super::*;

    /// How long a test waits for an event the puller must produce.
    const EVENT_BACKSTOP: Duration = Duration::from_secs(30);

    /// Sets its flag when dropped: owned by a source's closure, it reports
    /// that the puller dropped the stream.
    struct DropFlag(Arc<AtomicBool>);

    impl Drop for DropFlag {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    /// A puller started by [`spawn_puller`] and the runtime whose blocking
    /// pool runs it.
    struct Puller {
        runtime: tokio::runtime::Runtime,
        task: tokio::task::JoinHandle<()>,
    }

    impl Puller {
        /// Wait for the puller to end; an error is a puller that panicked.
        fn join(self) -> std::result::Result<(), tokio::task::JoinError> {
            self.runtime.block_on(self.task)
        }
    }

    /// Start the puller over `stream` as a write does, through
    /// [`spawn_puller`], so the channel under test is the one a write gets.
    /// The test thread stays outside the runtime and reads the channel with
    /// blocking calls.
    fn start_puller(stream: BodyStream) -> (mpsc::Receiver<StreamItem>, Puller) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime builds");
        let (rx, task) = {
            let _entered = runtime.enter();
            spawn_puller(stream)
        };
        (rx, Puller { runtime, task })
    }

    /// An endless source of one-byte chunks that counts its pulls, reports
    /// each count on `pulled`, and sets `dropped` when the stream goes.
    fn endless_source(
        pulls: Arc<AtomicUsize>,
        pulled: std::sync::mpsc::Sender<usize>,
        dropped: Arc<AtomicBool>,
    ) -> BodyStream {
        let flag = DropFlag(dropped);
        BodyStream::from_iter(std::iter::from_fn(move || {
            let _held = &flag;
            let count = pulls.fetch_add(1, Ordering::SeqCst) + 1;
            let _ = pulled.send(count);
            Some(Ok(vec![0u8]))
        }))
    }

    /// The chunks arrive in the order the source produced them, the end
    /// marker follows the last one, and the channel then closes.
    #[test]
    fn the_puller_ends_a_stream_with_the_end_marker() {
        let chunks = vec![vec![1u8, 2], vec![3u8], vec![4u8, 5, 6]];
        let (mut rx, puller) =
            start_puller(BodyStream::from_iter(chunks.clone().into_iter().map(Ok)));
        for expected in &chunks {
            match rx.blocking_recv() {
                Some(StreamItem::Chunk(chunk)) => assert_eq!(&chunk, expected),
                _ => panic!("a chunk arrives for every chunk of the source, in order"),
            }
        }
        assert!(
            matches!(rx.blocking_recv(), Some(StreamItem::End)),
            "the end marker follows the last chunk"
        );
        assert!(
            rx.blocking_recv().is_none(),
            "the channel closes after the end marker"
        );
        puller.join().expect("the puller ends by itself");
    }

    /// A source error reaches the feeder as the source's own value, and the
    /// source is not pulled again: a further pull here panics the puller.
    #[test]
    fn the_puller_forwards_a_source_error_and_stops_pulling() {
        let mut step = 0;
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            step += 1;
            match step {
                1 => Some(Ok(vec![7u8; 3])),
                2 => Some(Err(Error::new(
                    ErrorCode::PreconditionFailed,
                    "the source failed",
                )
                .with_next_action("retry the source")
                .with_context(ErrorContext::Identity {
                    new_etag: Some("source-etag".into()),
                }))),
                _ => panic!("the stream was pulled after its error"),
            }
        }));
        let (mut rx, puller) = start_puller(source);
        assert!(matches!(rx.blocking_recv(), Some(StreamItem::Chunk(chunk)) if chunk == [7u8; 3]));
        let Some(StreamItem::Failed(error)) = rx.blocking_recv() else {
            panic!("the source's error follows its chunk");
        };
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        assert_eq!(error.message(), "the source failed");
        assert_eq!(error.next_action(), Some("retry the source"));
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            })
        );
        assert!(
            rx.blocking_recv().is_none(),
            "nothing follows the source's error"
        );
        puller
            .join()
            .expect("the puller did not pull after the error");
    }

    /// A source that would yield again after its end is asked exactly once
    /// past its last chunk.
    #[test]
    fn the_puller_never_pulls_past_the_end() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let counted = pulls.clone();
        // Not latching: every pull but the third yields a chunk.
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            let pull = counted.fetch_add(1, Ordering::SeqCst) + 1;
            (pull != 3).then(|| Ok(vec![pull as u8]))
        }));
        let (mut rx, puller) = start_puller(source);
        assert!(matches!(rx.blocking_recv(), Some(StreamItem::Chunk(_))));
        assert!(matches!(rx.blocking_recv(), Some(StreamItem::Chunk(_))));
        assert!(matches!(rx.blocking_recv(), Some(StreamItem::End)));
        assert!(rx.blocking_recv().is_none());
        puller.join().expect("the puller ends by itself");
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            3,
            "two chunks and the one pull that answered the end"
        );
    }

    /// Once the receiver is gone the puller leaves and drops the stream,
    /// having pulled no more than the bridge can hold: the chunk received,
    /// the queue, and the one in its hand.
    #[test]
    fn the_puller_stops_when_the_receiver_is_gone() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let (pulled, _counts) = std::sync::mpsc::channel();
        let (mut rx, puller) = start_puller(endless_source(pulls.clone(), pulled, dropped.clone()));
        assert!(matches!(rx.blocking_recv(), Some(StreamItem::Chunk(_))));
        drop(rx);
        puller.join().expect("the puller ends by itself");
        let total = pulls.load(Ordering::SeqCst);
        assert!(
            (1..=STREAM_CHANNEL_CAPACITY + 2).contains(&total),
            "an endless source was pulled {total} times"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the puller dropped the stream"
        );
    }

    /// The read-ahead is the channel's capacity and one chunk in the
    /// puller's hand, exactly, on the channel a write's puller is given.
    /// With the receiver held and never read, an endless source is pulled
    /// `capacity + 1` times and no further: after the receiver goes and the
    /// puller has been joined nothing can pull, so the final count is the
    /// whole truth.
    #[test]
    fn the_channel_holds_two_chunks() {
        assert_eq!(STREAM_CHANNEL_CAPACITY, 2);
        let read_ahead = STREAM_CHANNEL_CAPACITY + 1;
        let pulls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let (pulled, counts) = std::sync::mpsc::channel();
        let (rx, puller) = start_puller(endless_source(pulls.clone(), pulled, dropped.clone()));
        loop {
            let count = counts
                .recv_timeout(EVENT_BACKSTOP)
                .expect("the puller fills the queue and takes one more chunk in hand");
            if count >= read_ahead {
                break;
            }
        }
        drop(rx);
        puller.join().expect("the puller ends by itself");
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            read_ahead,
            "the queue holds {STREAM_CHANNEL_CAPACITY} chunks and the puller one"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the puller dropped the stream"
        );
    }

    /// A source over `chunks` that counts its pulls and sets `dropped` when
    /// the stream goes. Not latching: a pull past the end is counted too.
    fn counted_source(
        chunks: Vec<Vec<u8>>,
        pulls: Arc<AtomicUsize>,
        dropped: Arc<AtomicBool>,
    ) -> BodyStream {
        let flag = DropFlag(dropped);
        let mut chunks = chunks.into_iter();
        BodyStream::from_iter(std::iter::from_fn(move || {
            let _held = &flag;
            pulls.fetch_add(1, Ordering::SeqCst);
            chunks.next().map(Ok)
        }))
    }

    /// The read-ahead of `chunks` up to `limit`, never abandoned.
    fn read(chunks: Vec<Vec<u8>>, limit: usize) -> Prefix {
        read_ahead(
            BodyStream::from_iter(chunks.into_iter().map(Ok)),
            limit,
            || false,
        )
        .expect("a read-ahead nobody abandoned answers")
        .expect("the source yields no error")
    }

    /// The buffers of a stream that ended within the limit.
    fn whole(prefix: Prefix) -> Vec<Vec<u8>> {
        match prefix {
            Prefix::Whole(buffers) => buffers,
            Prefix::Outran(_) => panic!("the stream ended within the limit"),
        }
    }

    /// The read-ahead of a stream that outran the limit.
    fn outran(prefix: Prefix) -> Pulled {
        match prefix {
            Prefix::Outran(pulled) => pulled,
            Prefix::Whole(_) => panic!("the stream outran the limit"),
        }
    }

    /// A chunk of `len` bytes in an allocation of `capacity`, as a source
    /// that reads into a fixed buffer and truncates it hands one over.
    fn truncated(capacity: usize, len: usize, fill: u8) -> Vec<u8> {
        let mut chunk = vec![fill; capacity];
        chunk.truncate(len);
        chunk
    }

    /// A stream that ends within the limit is handed back whole: its bytes
    /// in the order the source produced them.
    #[test]
    fn a_stream_that_ends_within_the_limit_is_whole_in_order() {
        let chunks = vec![vec![1u8, 2], vec![3u8], vec![4u8, 5, 6]];
        let buffers = whole(read(chunks, 1024));
        assert_eq!(buffers.concat(), [1u8, 2, 3, 4, 5, 6]);
        assert!(whole(read(Vec::new(), 1024)).is_empty());
    }

    /// The boundary is the limit itself: a stream of exactly that many
    /// bytes is whole, in one chunk or in several, and one byte more
    /// outruns it.
    #[test]
    fn a_stream_of_exactly_the_limit_is_whole_and_one_byte_more_outruns_it() {
        assert_eq!(
            whole(read(vec![vec![7u8; 1024]], 1024)).concat().len(),
            1024
        );
        assert_eq!(
            whole(read(vec![vec![7u8; 1000], vec![7u8; 24]], 1024))
                .concat()
                .len(),
            1024
        );
        let pulled = outran(read(vec![vec![7u8; 1000], vec![7u8; 25]], 1024));
        assert_eq!(pulled.head_len(), 1025);
        let pulled = outran(read(vec![vec![7u8; 1024], vec![7u8]], 1024));
        assert_eq!(pulled.head_len(), 1025);
        let pulled = outran(read(vec![vec![7u8]], 0));
        assert_eq!(pulled.head_len(), 1);
    }

    /// The read-ahead stops at the chunk that crosses the limit: nothing
    /// after it is pulled, the stream comes back positioned after it, and
    /// what follows is the rest of the source, in order.
    #[test]
    fn the_prefix_stops_at_the_chunk_that_crosses_the_limit_and_hands_the_stream_back_unpulled() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let chunks: Vec<Vec<u8>> = (0u8..6).map(|index| vec![index; 400]).collect();
        let source = counted_source(chunks, pulls.clone(), dropped.clone());
        let prefix = read_ahead(source, 1000, || false)
            .expect("the read-ahead answers")
            .expect("the source yields no error");
        let pulled = outran(prefix);
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            3,
            "1200 bytes cross a limit of 1000"
        );
        assert_eq!(pulled.head_len(), 1200);
        assert!(
            !dropped.load(Ordering::SeqCst),
            "the stream is handed back, not dropped"
        );
        let (head, mut rest) = pulled.into_parts();
        assert_eq!(
            head.concat(),
            [vec![0u8; 400], vec![1u8; 400], vec![2u8; 400]].concat()
        );
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            3,
            "taking the read-ahead apart pulls nothing"
        );
        for index in 3u8..6 {
            assert_eq!(rest.next_chunk().unwrap().unwrap(), vec![index; 400]);
        }
        assert!(rest.next_chunk().is_none());
        drop(rest);
        assert!(dropped.load(Ordering::SeqCst));
    }

    /// An empty chunk counts for nothing and is not kept: a stream of empty
    /// chunks alone is a whole stream of no bytes, and empty chunks around
    /// real ones neither cross a limit nor appear among the buffers.
    #[test]
    fn empty_chunks_are_dropped_from_the_prefix() {
        assert!(whole(read(vec![Vec::new(), Vec::new()], 1024)).is_empty());
        let buffers = whole(read(
            vec![Vec::new(), vec![7u8; 1024], Vec::new(), Vec::new()],
            1024,
        ));
        assert_eq!(buffers.concat().len(), 1024);
        assert!(buffers.iter().all(|buffer| !buffer.is_empty()));
        let pulled = outran(read(
            vec![Vec::new(), vec![1u8; 70_000], Vec::new(), vec![2u8; 70_000]],
            100_000,
        ));
        let (head, _rest) = pulled.into_parts();
        assert_eq!(head.len(), 2);
        assert!(head.iter().all(|buffer| !buffer.is_empty()));
    }

    /// A source that would yield again after its end is asked exactly once
    /// past its last chunk, and the reader drops it there.
    #[test]
    fn the_prefix_never_pulls_past_the_end() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let counted = pulls.clone();
        let flag = DropFlag(dropped.clone());
        // Not latching: every pull but the third yields a chunk.
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            let _held = &flag;
            let pull = counted.fetch_add(1, Ordering::SeqCst) + 1;
            (pull != 3).then(|| Ok(vec![pull as u8]))
        }));
        let prefix = read_ahead(source, 1024, || false)
            .expect("the read-ahead answers")
            .expect("the source yields no error");
        assert_eq!(whole(prefix).concat(), [1u8, 2]);
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            3,
            "two chunks and the one pull that answered the end"
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the reader dropped the stream"
        );
    }

    /// A source error is the read-ahead's answer as the source gave it:
    /// code, message, next action and context. The source is not pulled
    /// again (a further pull here panics) and the reader drops it.
    #[test]
    fn a_source_error_in_the_prefix_is_returned_unchanged_and_ends_the_pull() {
        let dropped = Arc::new(AtomicBool::new(false));
        let flag = DropFlag(dropped.clone());
        let mut step = 0;
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            let _held = &flag;
            step += 1;
            match step {
                1 => Some(Ok(vec![7u8; 3])),
                2 => Some(Err(Error::new(ErrorCode::Unsupported, "the source failed")
                    .with_next_action("retry the source")
                    .with_context(ErrorContext::Identity {
                        new_etag: Some("source-etag".into()),
                    }))),
                _ => panic!("the stream was pulled after its error"),
            }
        }));
        let Some(Err(error)) = read_ahead(source, 1024, || false) else {
            panic!("the source's error is the read-ahead's answer");
        };
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert_eq!(error.message(), "the source failed");
        assert_eq!(error.next_action(), Some("retry the source"));
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("source-etag".into()),
            })
        );
        assert!(
            dropped.load(Ordering::SeqCst),
            "the reader dropped the stream"
        );
    }

    /// A source that panics takes its reader with it; the waiter is told
    /// the stream ended without its end marker, never that it ended.
    #[test]
    fn a_source_that_panics_in_the_prefix_is_internal() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime builds");
        let mut step = 0;
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            step += 1;
            if step == 1 {
                Some(Ok(vec![7u8; 3]))
            } else {
                panic!("the source died");
            }
        }));
        let Err(error) = runtime.block_on(pull_prefix(source, 1024)) else {
            panic!("a reader that died answers no prefix");
        };
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(
            error.message(),
            "the write's stream ended without its end marker"
        );
    }

    /// A read-ahead whose waiter is gone stops before its next pull and
    /// drops the stream: a reader told so between two pulls makes no
    /// further one, and a reader inside a pull when the waiter goes
    /// finishes that pull and makes no other.
    #[test]
    fn an_abandoned_prefix_stops_between_pulls() {
        let pulls = Arc::new(AtomicUsize::new(0));
        let dropped = Arc::new(AtomicBool::new(false));
        let (pulled, _counts) = std::sync::mpsc::channel();
        let source = endless_source(pulls.clone(), pulled, dropped.clone());
        let seen = pulls.clone();
        let outcome = read_ahead(source, usize::MAX, move || seen.load(Ordering::SeqCst) >= 3);
        assert!(outcome.is_none(), "an abandoned read-ahead answers nothing");
        assert_eq!(pulls.load(Ordering::SeqCst), 3);
        assert!(
            dropped.load(Ordering::SeqCst),
            "the reader dropped the stream"
        );

        // Through `pull_prefix`: the waiter is dropped while the reader is
        // inside its second pull, which the source holds until told.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .build()
            .expect("a runtime builds");
        let pulls = Arc::new(AtomicUsize::new(0));
        let (entered, entries) = std::sync::mpsc::channel();
        let (resume, resumed) = std::sync::mpsc::channel::<()>();
        let (gone, went) = std::sync::mpsc::channel();
        struct Gone(std::sync::mpsc::Sender<()>);
        impl Drop for Gone {
            fn drop(&mut self) {
                let _ = self.0.send(());
            }
        }
        let flag = Gone(gone);
        let counted = pulls.clone();
        let source = BodyStream::from_iter(std::iter::from_fn(move || {
            let _held = &flag;
            let pull = counted.fetch_add(1, Ordering::SeqCst) + 1;
            if pull == 2 {
                let _ = entered.send(());
                let _ = resumed.recv_timeout(EVENT_BACKSTOP);
            }
            Some(Ok(vec![0u8]))
        }));
        let waiter = runtime.spawn(pull_prefix(source, usize::MAX));
        runtime.block_on(async {
            tokio::task::spawn_blocking(move || entries.recv_timeout(EVENT_BACKSTOP))
                .await
                .expect("the wait for the second pull runs")
                .expect("the reader reaches its second pull");
            waiter.abort();
            assert!(
                waiter.await.is_err_and(|error| error.is_cancelled()),
                "the waiter is dropped"
            );
        });
        resume
            .send(())
            .expect("the source is still held by its reader");
        went.recv_timeout(EVENT_BACKSTOP)
            .expect("the reader drops the stream once its pull returns");
        assert_eq!(
            pulls.load(Ordering::SeqCst),
            2,
            "the pull in hand finished and no other was made"
        );
    }

    /// The leading bytes of a read-ahead are taken across its buffers, and
    /// a read-ahead shorter than the count gives what it has.
    #[test]
    fn leading_bytes_span_buffers() {
        let pulled = outran(read(
            vec![vec![1u8; 70_000], vec![2u8; 70_000], vec![3u8; 70_000]],
            150_000,
        ));
        assert_eq!(pulled.head_len(), 210_000);
        assert_eq!(pulled.leading(4), [1u8; 4]);
        let leading = pulled.leading(140_001);
        assert_eq!(leading.len(), 140_001);
        assert_eq!(leading[..70_000], [1u8; 70_000]);
        assert_eq!(leading[70_000..140_000], [2u8; 70_000]);
        assert_eq!(leading[140_000], 3);
        assert_eq!(pulled.leading(1_000_000).len(), 210_000);
        assert!(pulled.leading(0).is_empty());
    }

    /// A source of one-byte chunks costs a bounded number of buffers: each
    /// is joined into until it is 64 KiB long, so 1 MiB and the byte that
    /// crosses it are sixteen full buffers and one more, none with spare
    /// capacity above the slack.
    #[test]
    fn short_chunks_are_joined_into_a_bounded_number_of_buffers() {
        const LIMIT: usize = 1024 * 1024;
        let source = BodyStream::from_iter((0..=LIMIT).map(|index| Ok(vec![index as u8])));
        let prefix = read_ahead(source, LIMIT, || false)
            .expect("the read-ahead answers")
            .expect("the source yields no error");
        let (head, _rest) = outran(prefix).into_parts();
        assert_eq!(head.len(), 17);
        for buffer in &head[..16] {
            assert_eq!(buffer.len(), PREFIX_JOIN_BYTES);
            assert!(buffer.capacity() - buffer.len() <= PREFIX_SLACK_BYTES);
        }
        assert_eq!(head[16].len(), 1);
        let bytes = head.concat();
        assert_eq!(bytes.len(), LIMIT + 1);
        assert!(
            bytes
                .iter()
                .enumerate()
                .all(|(index, byte)| *byte == index as u8),
            "the bytes are the source's, in order"
        );
    }

    /// A chunk of the join size or more is held as it arrived, in the
    /// allocation its source made: 64 KiB with no spare capacity, and 1 MiB
    /// with half as much again unused.
    #[test]
    fn a_chunk_of_the_join_size_or_more_is_held_as_it_arrived() {
        let exact = vec![1u8; PREFIX_JOIN_BYTES];
        let mut roomy = Vec::with_capacity(1024 * 1024 + 512 * 1024);
        roomy.resize(1024 * 1024, 2u8);
        let arrived = [
            (exact.as_ptr(), exact.capacity()),
            (roomy.as_ptr(), roomy.capacity()),
        ];
        let buffers = whole(read(vec![exact, roomy], 16 * 1024 * 1024));
        assert_eq!(buffers.len(), 2);
        for (buffer, (pointer, capacity)) in buffers.iter().zip(arrived) {
            assert_eq!(buffer.as_ptr(), pointer, "the chunk was not copied");
            assert_eq!(
                buffer.capacity(),
                capacity,
                "the allocation is the source's"
            );
        }
    }

    /// A short chunk that arrives in a larger allocation gives the spare
    /// capacity back, so a source that reads into 64 KiB buffers and
    /// truncates them holds the bytes it yielded and little more: every
    /// buffer keeps at most the slack, whether full and short chunks
    /// alternate or every chunk is short.
    #[test]
    fn short_chunks_that_arrive_in_larger_allocations_are_trimmed() {
        const LIMIT: usize = 10 * 1024 * 1024;

        /// Read an endless stream of `chunk(index)` ahead up to the limit
        /// and judge what is held.
        fn assert_trimmed(shape: &str, chunk: fn(usize) -> Vec<u8>) {
            let source = BodyStream::from_iter((0usize..).map(move |index| Ok(chunk(index))));
            let prefix = read_ahead(source, LIMIT, || false)
                .expect("the read-ahead answers")
                .expect("the source yields no error");
            let (head, _rest) = outran(prefix).into_parts();
            let pulled: usize = head.iter().map(Vec::len).sum();
            assert!(pulled > LIMIT, "{shape}");
            for buffer in &head {
                assert!(
                    buffer.capacity() - buffer.len() <= PREFIX_SLACK_BYTES,
                    "{shape}: a buffer of {} bytes holds {}",
                    buffer.len(),
                    buffer.capacity()
                );
            }
            let held: usize = head.iter().map(Vec::capacity).sum();
            assert!(
                held <= pulled + head.len() * PREFIX_SLACK_BYTES,
                "{shape}: {held} bytes held for {pulled} pulled"
            );
            // The chunks the read-ahead took, made again.
            let mut expected = Vec::new();
            for index in 0usize.. {
                if expected.len() > LIMIT {
                    break;
                }
                expected.extend_from_slice(&chunk(index));
            }
            assert!(
                head.concat() == expected,
                "{shape}: the content is the source's"
            );
        }

        assert_trimmed("full and one-byte chunks alternate", |index| {
            let len = if index % 2 == 0 { PREFIX_JOIN_BYTES } else { 1 };
            truncated(PREFIX_JOIN_BYTES, len, index as u8)
        });
        assert_trimmed("100-byte chunks alone", |index| {
            truncated(PREFIX_JOIN_BYTES, 100, index as u8)
        });
    }

    /// The last buffer has nothing after it to close it, so the end of the
    /// read-ahead does: for a stream that ended and for one that outran the
    /// limit alike.
    #[test]
    fn the_last_buffer_is_closed_when_the_read_ahead_ends() {
        let buffers = whole(read(vec![truncated(PREFIX_JOIN_BYTES, 10, 1)], 1024));
        assert_eq!(buffers.len(), 1);
        assert_eq!(buffers[0], [1u8; 10]);
        assert!(buffers[0].capacity() - buffers[0].len() <= PREFIX_SLACK_BYTES);

        let pulled = outran(read(
            vec![
                vec![1u8; PREFIX_JOIN_BYTES],
                truncated(PREFIX_JOIN_BYTES, 10, 2),
            ],
            PREFIX_JOIN_BYTES,
        ));
        let (head, _rest) = pulled.into_parts();
        assert_eq!(head.len(), 2);
        assert_eq!(head[1], [2u8; 10]);
        assert!(head[1].capacity() - head[1].len() <= PREFIX_SLACK_BYTES);
    }
}
