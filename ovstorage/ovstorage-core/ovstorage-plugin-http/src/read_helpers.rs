// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::Arc;

use ovstorage_plugin::*;

pub(crate) async fn stage_read_result_to_local_delegate(
    result: ReadResult,
    cancel: Option<CancellationToken>,
) -> Result<LocalDelegate> {
    match result {
        ReadResult::LocalDelegate(local) => Ok(local),
        ReadResult::Bytes { bytes, info } => {
            let stream: ReadStream = Box::pin(futures::stream::once(async move {
                Ok(bytes::Bytes::from(bytes))
            }));
            Ok(staged_delegate(materialize(stream, cancel).await?, info))
        }
        ReadResult::Stream { stream, info } => {
            Ok(staged_delegate(materialize(stream, cancel).await?, info))
        }
        ReadResult::Redirect(_) => Err(Error::new(
            ErrorCode::Unsupported,
            "materialize could not follow the backend read redirect",
        )),
    }
}

/// A delegate for a temp file this module staged. Its guard owns the file and
/// deletes it when the last clone of the delegate drops. That also makes the
/// delegate pinned, which holds: nothing else knows the path, so nothing else
/// writes, replaces or removes the file while the delegate is held.
fn staged_delegate(path: std::path::PathBuf, info: ObjectInfo) -> LocalDelegate {
    LocalDelegate {
        guard: Some(Arc::new(TempPathGuard(Some(path.clone()))) as Arc<dyn Send + Sync>),
        path,
        info,
    }
}

async fn materialize(
    stream: ReadStream,
    cancel: Option<CancellationToken>,
) -> Result<std::path::PathBuf> {
    let named = tempfile::NamedTempFile::new().map_err(ovstorage_layer::io_error)?;
    let (file, path) = named
        .keep()
        .map_err(|error| ovstorage_layer::io_error(error.error))?;
    // Close this empty reservation before the writer makes its inode dirty.
    drop(file);
    materialize_to_path(stream, cancel, path).await
}

async fn materialize_to_path(
    mut stream: ReadStream,
    cancel: Option<CancellationToken>,
    path: std::path::PathBuf,
) -> Result<std::path::PathBuf> {
    let guard = TempPathGuard(Some(path));
    let file = tokio::fs::File::create(guard.path())
        .await
        .map_err(ovstorage_layer::io_error)?;
    let mut writer = StagedWriter(Some(OpenStagedFile { file, guard }));
    let written = write_staged(&mut stream, &cancel, writer.file()).await;
    // Closing a large dirty file can wait for writeback, so every exit closes
    // on the blocking pool: here for a finished, failed or cancelled copy,
    // and in `StagedWriter`'s drop for a caller dropped mid-copy.
    let closed = writer.close(written.is_ok()).await;
    written?;
    let mut guard = closed?.expect("a written file keeps its path");
    check_cancelled(&cancel)?;
    Ok(guard.take())
}

/// Copy `stream` into `file` and flush it, honouring `cancel` between chunks.
async fn write_staged(
    stream: &mut ReadStream,
    cancel: &Option<CancellationToken>,
    file: &mut tokio::fs::File,
) -> Result<()> {
    use futures::StreamExt as _;
    use tokio::io::AsyncWriteExt as _;

    check_cancelled(cancel)?;
    loop {
        let next = match cancel.as_ref() {
            Some(cancel) => {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {
                        return Err(Error::new(ErrorCode::Cancelled, "cancelled by caller"));
                    }
                    next = stream.next() => next,
                }
            }
            None => stream.next().await,
        };
        let Some(chunk) = next else {
            break;
        };
        file.write_all(&chunk?)
            .await
            .map_err(ovstorage_layer::io_error)?;
        check_cancelled(cancel)?;
    }
    check_cancelled(cancel)?;
    // Await Tokio's pending write before handing out the path. The delegate
    // owns this private file and does not need it to survive a crash.
    file.flush().await.map_err(ovstorage_layer::io_error)
}

/// A staged writer and the guard retained until its pending I/O and close
/// finish. Windows can refuse to unlink a file while its writer is open.
struct OpenStagedFile {
    file: tokio::fs::File,
    guard: TempPathGuard,
}

impl OpenStagedFile {
    /// Drain pending I/O, close the writer and return its path guard. Call
    /// only on the blocking pool: both the drain and close can block.
    fn close(self) -> TempPathGuard {
        let Self { file, guard } = self;
        #[cfg(test)]
        tests::close_hook::run(guard.path(), tests::close_hook::Point::BeforeDrain);
        // `write_all` can return while Tokio's blocking write still owns the
        // OS handle. Error/cancel/drop paths skip the successful copy's flush,
        // so dropping only the Tokio wrapper would let the guard unlink early.
        // `into_std` waits for that operation without adding a durability sync.
        drop(futures::executor::block_on(file.into_std()));
        #[cfg(test)]
        tests::close_hook::run(guard.path(), tests::close_hook::Point::Closed);
        guard
    }
}

/// Owns the staged writer until it is closed on the blocking pool.
struct StagedWriter(Option<OpenStagedFile>);

impl StagedWriter {
    fn file(&mut self) -> &mut tokio::fs::File {
        &mut self.0.as_mut().expect("staged writer is open").file
    }

    /// Close on the blocking pool. `keep` returns the path guard; otherwise
    /// the job also unlinks the path. A caller dropped while this waits still
    /// lets the job close the file before the path is removed.
    async fn close(mut self, keep: bool) -> Result<Option<TempPathGuard>> {
        let open = self.0.take().expect("staged writer is open");
        tokio::task::spawn_blocking(move || {
            let guard = open.close();
            keep.then_some(guard)
        })
        .await
        .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))
    }
}

impl Drop for StagedWriter {
    fn drop(&mut self) {
        let Some(open) = self.0.take() else {
            return;
        };
        // A caller dropped mid-copy: close and unlink in the background.
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => drop(runtime.spawn_blocking(move || drop(open.close()))),
            Err(_) => drop(open.close()),
        }
    }
}

fn check_cancelled(cancel: &Option<CancellationToken>) -> Result<()> {
    if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
        return Err(Error::new(ErrorCode::Cancelled, "cancelled by caller"));
    }
    Ok(())
}

struct TempPathGuard(Option<std::path::PathBuf>);

impl TempPathGuard {
    fn path(&self) -> &std::path::Path {
        self.0.as_deref().expect("temporary path is present")
    }

    fn take(&mut self) -> std::path::PathBuf {
        self.0.take().expect("temporary path is present")
    }
}

impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::Path;
    use std::sync::mpsc;
    use std::time::Duration;

    const WAIT: Duration = Duration::from_secs(10);

    /// Per-path hooks around the I/O drain and actual close. Tests can hold
    /// the close job without serializing it behind an outstanding write.
    pub(super) mod close_hook {
        use std::path::{Path, PathBuf};
        use std::sync::Mutex;

        #[derive(Clone, Copy, PartialEq, Eq)]
        pub(in super::super) enum Point {
            BeforeDrain,
            Closed,
        }

        type Hook = Box<dyn FnOnce() + Send>;
        static HOOKS: Mutex<Vec<(PathBuf, Point, Hook)>> = Mutex::new(Vec::new());

        pub(in super::super) fn set(path: &Path, point: Point, hook: Hook) {
            HOOKS
                .lock()
                .unwrap()
                .push((path.to_path_buf(), point, hook));
        }

        pub(in super::super) fn run(path: &Path, point: Point) {
            let hook = {
                let mut hooks = HOOKS.lock().unwrap();
                hooks
                    .iter()
                    .position(|(hooked, at, _)| hooked == path && *at == point)
                    .map(|index| hooks.swap_remove(index).2)
            };
            if let Some(hook) = hook {
                hook();
            }
        }
    }

    /// Hold the close of `path`'s writer until released. The receiver gets,
    /// on the test thread, whether the path still existed during the close.
    fn hold_close(path: &Path) -> (mpsc::Receiver<bool>, mpsc::Sender<()>) {
        let (entered, wait_for_entry) = mpsc::channel();
        let (release, wait_for_release) = mpsc::channel::<()>();
        let watched = path.to_path_buf();
        close_hook::set(
            path,
            close_hook::Point::Closed,
            Box::new(move || {
                let _ = entered.send(watched.is_file());
                let _ = wait_for_release.recv_timeout(WAIT);
            }),
        );
        (wait_for_entry, release)
    }

    fn one_worker_runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap()
    }

    /// Wait for the held close to start, then require the only worker to run
    /// another task meanwhile. Returns whether the path existed during close.
    fn close_started_off_the_worker(
        runtime: &tokio::runtime::Runtime,
        entered: &mpsc::Receiver<bool>,
        release: &mpsc::Sender<()>,
    ) -> bool {
        let existed = match entered.recv_timeout(WAIT) {
            Ok(existed) => existed,
            Err(error) => panic!("the staged writer was not closed through its close job: {error}"),
        };
        let (probe, wait_for_probe) = mpsc::channel();
        runtime.spawn(async move { probe.send(()).unwrap() });
        if wait_for_probe.recv_timeout(Duration::from_secs(3)).is_err() {
            release.send(()).unwrap();
            panic!("closing the staged file held the only worker");
        }
        existed
    }

    /// Run `spawn_blocking(|| ())` behind the held close: on the only
    /// blocking thread it completes after the close job and its cleanup.
    fn drain_blocking_pool(runtime: &tokio::runtime::Runtime) {
        runtime.block_on(async { tokio::task::spawn_blocking(|| ()).await.unwrap() });
    }

    #[test]
    fn staged_file_close_does_not_hold_the_worker_and_keeps_cleanup_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("staged");
        let (entered, release) = hold_close(&path);
        let runtime = one_worker_runtime();
        let stream: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from_static(
            b"body",
        ))]));
        let materialize = runtime.spawn(materialize_to_path(stream, None, path.clone()));
        let existed = close_started_off_the_worker(&runtime, &entered, &release);
        materialize.abort();
        assert!(matches!(runtime.block_on(materialize), Err(error) if error.is_cancelled()));
        assert!(
            path.is_file(),
            "abandonment must retain cleanup until close"
        );
        release.send(()).unwrap();
        drain_blocking_pool(&runtime);
        assert!(existed, "the path must outlive its writer's close");
        assert!(!path.exists());
    }

    #[test]
    fn abandoned_staged_writes_close_off_the_worker_before_cleanup() {
        for exit in ["stream error", "cancel", "dropped caller"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("partial");
            let (entered, release) = hold_close(&path);
            let runtime = one_worker_runtime();
            let token = CancellationToken::new();
            let partial = || Ok(bytes::Bytes::from_static(b"partial"));
            let (polled_again, wait_for_poll) = mpsc::channel();
            let stream: ReadStream = match exit {
                "stream error" => Box::pin(futures::stream::iter([
                    partial(),
                    Err(Error::new(ErrorCode::Transient, "stream failed")),
                ])),
                "cancel" => {
                    let cancel = token.clone();
                    Box::pin(futures::stream::once(async move {
                        cancel.cancel();
                        partial()
                    }))
                }
                _ => {
                    use futures::StreamExt as _;
                    // The second poll follows the first chunk's write.
                    Box::pin(
                        futures::stream::iter([partial()]).chain(futures::stream::once(
                            async move {
                                polled_again.send(()).unwrap();
                                futures::future::pending().await
                            },
                        )),
                    )
                }
            };
            let materialize = runtime.spawn(materialize_to_path(stream, Some(token), path.clone()));
            if exit == "dropped caller" {
                wait_for_poll
                    .recv_timeout(WAIT)
                    .expect("the first chunk must be written");
                materialize.abort();
            }
            let existed = close_started_off_the_worker(&runtime, &entered, &release);
            release.send(()).unwrap();
            let result = runtime.block_on(materialize);
            match exit {
                "stream error" => {
                    assert_eq!(result.unwrap().unwrap_err().code(), ErrorCode::Transient)
                }
                "cancel" => assert_eq!(result.unwrap().unwrap_err().code(), ErrorCode::Cancelled),
                _ => assert!(matches!(result, Err(error) if error.is_cancelled())),
            }
            drain_blocking_pool(&runtime);
            assert!(existed, "{exit}: the path must outlive its writer's close");
            assert!(!path.exists(), "{exit}: the partial file must be removed");
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn abandoned_staged_writes_drain_inflight_io_before_cleanup() {
        use futures::StreamExt as _;
        use std::os::fd::AsRawFd as _;
        use std::os::unix::ffi::OsStrExt as _;
        use std::os::unix::fs::OpenOptionsExt as _;
        use std::time::Instant;

        for exit in ["stream error", "cancel", "dropped caller"] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("held-write");
            let c_path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
            // SAFETY: the NUL-terminated path is valid for this call.
            assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
            // Declare the reader after the runtime: on a failed assertion it
            // releases the blocked write before runtime shutdown waits for it.
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .max_blocking_threads(2)
                .enable_all()
                .build()
                .unwrap();
            // Opening a nonblocking reader lets materialize open its writer,
            // but nobody drains the FIFO until the close is observed waiting.
            let reader = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NONBLOCK)
                .open(&path)
                .unwrap();
            // SAFETY: the live reader owns this FIFO descriptor.
            let capacity = unsafe { libc::fcntl(reader.as_raw_fd(), libc::F_GETPIPE_SZ) };
            assert!(capacity > 0);
            // One chunk fits Tokio's write buffer but cannot fit in the FIFO,
            // so write_all returns with a real OS write still in flight.
            const CHUNK_BYTES: usize = 2 * 1024 * 1024;
            assert!((capacity as usize) < CHUNK_BYTES);
            let (draining, wait_for_drain) = mpsc::channel();
            close_hook::set(
                &path,
                close_hook::Point::BeforeDrain,
                Box::new(move || {
                    let _ = draining.send(());
                }),
            );
            let (closed, wait_for_close) = mpsc::channel();
            close_hook::set(
                &path,
                close_hook::Point::Closed,
                Box::new(move || {
                    let _ = closed.send(());
                }),
            );
            let (polled_again, wait_for_poll) = mpsc::channel();
            let token = CancellationToken::new();
            let stream: ReadStream = Box::pin(
                futures::stream::iter([Ok(bytes::Bytes::from(vec![b'x'; CHUNK_BYTES]))]).chain(
                    futures::stream::once(async move {
                        let _ = polled_again.send(());
                        if exit == "stream error" {
                            Err(Error::new(ErrorCode::Transient, "stream failed"))
                        } else {
                            futures::future::pending().await
                        }
                    }),
                ),
            );
            let materialize = runtime.spawn(materialize_to_path(
                stream,
                Some(token.clone()),
                path.clone(),
            ));
            wait_for_poll
                .recv_timeout(WAIT)
                .expect("write_all must return before the OS write completes");
            let deadline = Instant::now() + WAIT;
            loop {
                let mut buffered: libc::c_int = 0;
                // SAFETY: the descriptor is live and buffered is writable.
                assert_eq!(
                    unsafe { libc::ioctl(reader.as_raw_fd(), libc::FIONREAD, &mut buffered) },
                    0
                );
                if buffered == capacity {
                    break;
                }
                assert!(Instant::now() < deadline, "the write must fill the FIFO");
                std::thread::sleep(Duration::from_millis(1));
            }
            match exit {
                "cancel" => token.cancel(),
                "dropped caller" => materialize.abort(),
                _ => {}
            }
            wait_for_drain
                .recv_timeout(WAIT)
                .expect("the second blocking worker must admit the close");
            let (probe, wait_for_probe) = mpsc::channel();
            runtime.spawn(async move {
                let _ = probe.send(());
            });
            let worker_progressed = wait_for_probe.recv_timeout(WAIT).is_ok();
            let closed_early = wait_for_close
                .recv_timeout(Duration::from_millis(100))
                .is_ok();
            let retained = path.exists();

            // Releasing the reader makes the pending write fail with EPIPE.
            // Even that error must be drained before close and path cleanup.
            drop(reader);
            if !closed_early {
                wait_for_close
                    .recv_timeout(WAIT)
                    .expect("close must finish after the pending write ends");
            }
            let result = runtime.block_on(materialize);
            match exit {
                "stream error" => {
                    assert_eq!(result.unwrap().unwrap_err().code(), ErrorCode::Transient)
                }
                "cancel" => assert_eq!(result.unwrap().unwrap_err().code(), ErrorCode::Cancelled),
                _ => assert!(matches!(result, Err(error) if error.is_cancelled())),
            }
            // The close hook runs before unlink, so join the blocking jobs
            // even when materialize's waiter was aborted.
            drop(runtime);
            assert!(
                worker_progressed,
                "{exit}: the I/O drain blocked the worker"
            );
            assert!(
                !closed_early,
                "{exit}: close ran before the pending write ended"
            );
            assert!(retained, "{exit}: the pending writer lost its path");
            assert!(!path.exists(), "{exit}: the partial file must be removed");
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn materialize_reports_the_last_write_error_and_removes_its_path() {
        std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .expect("/dev/full must be openable for writing");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("staged-full");
        // Tokio's final flush observes a write error after accepting the last chunk.
        std::os::unix::fs::symlink("/dev/full", &path).unwrap();
        let stream: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from_static(
            b"last chunk",
        ))]));

        let error = materialize_to_path(stream, None, path.clone())
            .await
            .expect_err("the final flush must report the failed write");
        let expected = ovstorage_layer::io_error(std::io::Error::from_raw_os_error(libc::ENOSPC));
        assert_eq!(error.code(), expected.code());
        assert_eq!(error.message(), expected.message());
        assert!(std::fs::symlink_metadata(&path).is_err());
    }

    #[tokio::test]
    async fn materialize_removes_partial_file_after_stream_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial-error.tmp");
        let stream: ReadStream = Box::pin(futures::stream::iter([
            Ok(bytes::Bytes::from_static(b"partial")),
            Err(Error::new(ErrorCode::Transient, "stream failed")),
        ]));

        let error = materialize_to_path(stream, None, path.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn materialize_prioritizes_cancel_and_removes_partial_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("partial-cancel.tmp");
        let token = CancellationToken::new();
        let cancel_in_stream = token.clone();
        let stream: ReadStream = Box::pin(futures::stream::once(async move {
            cancel_in_stream.cancel();
            Ok(bytes::Bytes::from_static(b"partial"))
        }));

        let error = materialize_to_path(stream, Some(token), path.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn materialize_rejects_pre_cancelled_ready_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pre-cancelled.tmp");
        let token = CancellationToken::new();
        token.cancel();
        let stream: ReadStream = Box::pin(futures::stream::once(async {
            Ok(bytes::Bytes::from_static(b"ready"))
        }));

        let error = materialize_to_path(stream, Some(token), path.clone())
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(!path.exists());
    }
}
