// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Which threads run this image's completions and Layer work.
//!
//! A host that wraps the async API in a blocking call asks
//! [`is_runtime_thread`] before it blocks, and fails the call instead of
//! waiting when the answer is `true`: on such a thread, delivering the
//! completion it would wait for may need the thread itself.
//!
//! The marker is a per-thread depth counter. A thread this image starts for
//! ovstorage work enters once and never leaves; a call another image makes
//! into this one (a slot completion, a host callback) enters on arrival and
//! leaves on return, so entries nest.

use std::cell::Cell;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Threads [`mark_runtime_thread`] marked that have not exited. Rust-side
/// bookkeeping read through [`marked_thread_count`]; not part of the plugin ABI.
/// cbindgen:ignore
static MARKED_LIVE: AtomicUsize = AtomicUsize::new(0);

/// Counts its thread in [`MARKED_LIVE`] from the first mark until the
/// thread's locals are destroyed at exit.
struct MarkedLive;

impl MarkedLive {
    fn new() -> Self {
        MARKED_LIVE.fetch_add(1, Ordering::SeqCst);
        Self
    }
}

impl Drop for MarkedLive {
    fn drop(&mut self) {
        MARKED_LIVE.fetch_sub(1, Ordering::SeqCst);
    }
}

thread_local! {
    static DEPTH: Cell<usize> = const { Cell::new(0) };
    static LIVE: MarkedLive = MarkedLive::new();
}

/// Whether the calling thread is one of this image's runtime or callback
/// threads: a thread on which blocking until an ovstorage operation completes
/// can deadlock, because delivering that completion may need this very thread.
///
/// Returns `true`:
/// - on the workers and blocking-pool threads of the runtime that drives
///   exported Layers and plugin slots, and of the runtime that commits
///   interactive authentication;
/// - on the threads that bridge plugin streams, fan out directory watches,
///   hold a credential-store lock, and retire abandoned foreign Layers;
/// - on the threads the in-repo Layer crates start for Layer work (alias
///   replacement, authz watch, and the Nucleus, broker-client and
///   services-client pumps and the runtimes those pumps build), which mark
///   themselves the same way;
/// - on any other thread, for as long as a plugin's call into this image is
///   in progress on it: a slot completion, a pushed directory-watch event or
///   terminal, a host callback (log, secret store, refresh lock, tracing,
///   metrics), a pull or release of a stream
///   this image handed out (body, auth event, directory change, root-info and
///   connection updates), or a fallible synchronous slot (`list_kinds`,
///   `invalidate_cached_metadata_subtree`) of a Layer this image exported.
///
/// Returns `false` on every other thread. A thread that gets `false` is not
/// one ovstorage needs to deliver any completion. Executors the host owns are
/// not covered: a host runtime worker or event-loop thread answers `false`,
/// yet blocking it stalls an operation that needs work on that executor (a
/// host Layer, a credential provider, a future the host's runtime polls), so
/// do not block a thread of any executor the operation depends on. The answer
/// is the same for every
/// Stack, because these runtimes and the loaded plugins are shared by all of
/// them. Each linked image keeps its own marker: a plugin cdylib's own
/// threads are visible here only while they are inside a call into this image.
///
/// The answer is a thread-local read, cheap enough to call before every
/// blocking wait.
#[must_use]
pub fn is_runtime_thread() -> bool {
    DEPTH.with(|depth| depth.get() != 0)
}

/// Mark the calling thread as an ovstorage thread for the rest of its life,
/// and block the host's signals on it
/// ([`ovstorage_layer::host_signals`]), so a process-directed `SIGINT` or
/// `SIGTERM` reaches a thread the host owns. Called first on every thread
/// this image starts for ovstorage work, and as a runtime's `on_thread_start`
/// hook, which runs on every worker and blocking-pool thread whichever thread
/// spawned it.
#[doc(hidden)]
pub fn mark_runtime_thread() {
    ovstorage_layer::host_signals::block_host_signals_on_this_thread();
    LIVE.with(|_| {});
    enter_depth();
}

/// How many threads this image has marked with [`mark_runtime_thread`] and
/// that have not exited: every thread this image starts for ovstorage work,
/// including runtime workers and blocking-pool threads, and none the host or
/// the operating system starts. A thread that only entered through
/// [`enter_runtime_thread`] is not counted. Tests bound ovstorage's threads
/// with it rather than with the process's thread count.
#[doc(hidden)]
#[must_use]
pub fn marked_thread_count() -> usize {
    MARKED_LIVE.load(Ordering::SeqCst)
}

fn enter_depth() {
    DEPTH.with(|depth| depth.set(depth.get().saturating_add(1)));
}

/// A multi-thread Tokio runtime, like `Runtime::new()`, whose workers and
/// blocking threads are marked. For pumps that build their own runtime.
#[doc(hidden)]
pub fn marked_multi_thread_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_start(mark_runtime_thread)
        .build()
}

/// Mark the calling thread until the returned guard drops. Held across a
/// call another image makes into this one. The thread belongs to someone
/// else, so its signal mask is left as it is.
#[doc(hidden)]
pub fn enter_runtime_thread() -> RuntimeThreadGuard {
    enter_depth();
    RuntimeThreadGuard {
        _not_send: PhantomData,
    }
}

/// Undoes one [`enter_runtime_thread`] on the thread that entered.
#[doc(hidden)]
#[must_use = "the thread is marked only while the guard lives"]
pub struct RuntimeThreadGuard {
    _not_send: PhantomData<*const ()>,
}

impl Drop for RuntimeThreadGuard {
    fn drop(&mut self) {
        DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn guards_nest_and_stay_on_their_thread() {
        let spawn_unmarked = || std::thread::spawn(is_runtime_thread).join().unwrap();
        assert!(!is_runtime_thread());
        let outer = enter_runtime_thread();
        assert!(is_runtime_thread());
        let inner = enter_runtime_thread();
        drop(inner);
        assert!(is_runtime_thread());
        assert!(!spawn_unmarked());
        drop(outer);
        assert!(!is_runtime_thread());
    }

    #[test]
    fn a_marked_thread_is_counted_while_it_lives() {
        // Other tests in this binary mark and retire threads concurrently,
        // so only a lower bound is stable: a parked marked thread keeps the
        // count above zero. Exact counting is the watch-topology contract's.
        let (release_tx, release) = std::sync::mpsc::channel::<()>();
        let (marked_tx, marked) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            mark_runtime_thread();
            mark_runtime_thread();
            marked_tx.send(()).unwrap();
            // Returns when the test drops the sender.
            let _ = release.recv();
        });
        marked.recv().unwrap();
        assert!(marked_thread_count() >= 1);
        drop(release_tx);
        thread.join().unwrap();
    }

    #[test]
    fn a_marked_thread_stays_marked() {
        let observed = std::thread::spawn(|| {
            mark_runtime_thread();
            drop(enter_runtime_thread());
            is_runtime_thread()
        })
        .join()
        .unwrap();
        assert!(observed);
    }

    #[test]
    fn a_pump_runtime_marks_its_workers() {
        let runtime = marked_multi_thread_runtime().unwrap();
        let (on_worker, on_blocking) = runtime.block_on(async {
            let worker = tokio::spawn(async { is_runtime_thread() }).await.unwrap();
            let blocking = tokio::task::spawn_blocking(is_runtime_thread)
                .await
                .unwrap();
            (worker, blocking)
        });
        assert!(on_worker);
        assert!(on_blocking);
    }

    #[cfg(unix)]
    #[test]
    fn marked_threads_block_host_signals_and_entered_threads_keep_their_mask() {
        use ovstorage_layer::host_signals::blocks_host_signals;
        let (marked, entered) = std::thread::spawn(|| {
            let entered = {
                let _guard = enter_runtime_thread();
                blocks_host_signals()
            };
            mark_runtime_thread();
            (blocks_host_signals(), entered)
        })
        .join()
        .unwrap();
        assert!(marked);
        assert!(!entered);
    }

    #[cfg(unix)]
    #[test]
    fn runtime_workers_block_host_signals_whoever_spawns_them() {
        use ovstorage_layer::host_signals::blocks_host_signals;
        for runtime in [
            crate::ffi_runtime::runtime(),
            &marked_multi_thread_runtime().unwrap(),
        ] {
            let (on_worker, on_blocking) = runtime.block_on(async {
                let worker = tokio::spawn(async { blocks_host_signals() }).await.unwrap();
                let blocking = tokio::task::spawn_blocking(blocks_host_signals)
                    .await
                    .unwrap();
                (worker, blocking)
            });
            assert!(on_worker);
            assert!(on_blocking);
        }
        assert!(!blocks_host_signals());
    }

    #[test]
    fn the_plugin_runtime_threads_are_marked() {
        let (on_worker, on_blocking) = crate::ffi_runtime::runtime().block_on(async {
            let worker = tokio::spawn(async { is_runtime_thread() }).await.unwrap();
            let blocking = tokio::task::spawn_blocking(is_runtime_thread)
                .await
                .unwrap();
            (worker, blocking)
        });
        assert!(on_worker);
        assert!(on_blocking);
        assert!(!is_runtime_thread());
    }
}
