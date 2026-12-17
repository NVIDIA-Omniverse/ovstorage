// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Which threads receive the signals a host application handles.
//!
//! The kernel delivers a process-directed signal (Ctrl-C's `SIGINT`, a
//! supervisor's `SIGTERM`) to any one thread that does not block it. A host
//! whose handler has to run on a particular thread to take effect misses the
//! signal when an ovstorage thread receives it instead: CPython runs Python
//! signal handlers only on its main thread, and `asyncio.run` waits in the
//! selector without a wakeup fd, so a `SIGINT` taken by an ovstorage thread
//! leaves the event loop asleep until some unrelated event wakes it.
//!
//! Every thread ovstorage starts therefore blocks [`HOST_SIGNALS`] for its
//! whole life, which leaves their delivery to the host's own threads. The
//! signal mask is inherited, so threads those threads start (a library's
//! helper thread, a runtime's blocking pool) block them too; where a library
//! starts a thread from the host's thread, ovstorage blocks the signals
//! around that call ([`block_host_signals_for_scope`]). Host code that runs
//! on an ovstorage thread, such as a Python callback, runs with the host's
//! own choice for them ([`HostSignalMask::apply_for_scope`]), so a process it
//! spawns inherits that choice rather than ovstorage's. Synchronous
//! signals (`SIGSEGV`, `SIGBUS`, `SIGFPE`, `SIGILL`, `SIGPIPE`), the profiling
//! timers (`SIGPROF`, `SIGVTALRM`) and real-time signals stay deliverable:
//! they are directed at the thread that raised them or are used by tools that
//! sample every thread.
//!
//! On Windows there is no per-thread signal mask and nothing to block: console
//! control events (Ctrl-C, Ctrl-Break) run their handlers on a thread the
//! system creates for that event, and CPython's handler wakes the event loop
//! through the loop's own wakeup socket.
//!
//! The C sources' `ovc_thread_create` blocks the same set.

/// The asynchronous, process-directed signals a host application installs
/// handlers for: terminal and job-control interrupts, termination requests,
/// user-defined signals, `alarm` expiry and terminal resizes.
#[cfg(unix)]
pub const HOST_SIGNALS: &[libc::c_int] = &[
    libc::SIGHUP,
    libc::SIGINT,
    libc::SIGQUIT,
    libc::SIGTERM,
    libc::SIGUSR1,
    libc::SIGUSR2,
    libc::SIGALRM,
    libc::SIGWINCH,
];

#[cfg(unix)]
fn host_signal_set() -> libc::sigset_t {
    // SAFETY: `sigemptyset` initializes the set it is given, and every
    // `sigaddset` operand is a valid signal number from `HOST_SIGNALS`.
    unsafe {
        let mut set = std::mem::zeroed::<libc::sigset_t>();
        libc::sigemptyset(&mut set);
        for &signal in HOST_SIGNALS {
            libc::sigaddset(&mut set, signal);
        }
        set
    }
}

/// Block the host's signals on the calling thread for the rest of its life,
/// so a process-directed signal reaches one of the host's threads instead.
/// Called first on every thread ovstorage starts; never called on a thread
/// the host owns. A no-op on Windows.
#[doc(hidden)]
pub fn block_host_signals_on_this_thread() {
    #[cfg(unix)]
    {
        let set = host_signal_set();
        // SAFETY: `set` is an initialized signal set and the old-mask
        // pointer may be null. `pthread_sigmask` changes only the calling
        // thread's mask and cannot fail for `SIG_BLOCK` with a valid set.
        unsafe {
            libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        }
    }
}

/// Restores the calling thread's signal mask when dropped. Returned by
/// [`block_host_signals_for_scope`] and [`HostSignalMask::apply_for_scope`].
#[doc(hidden)]
#[must_use = "the mask is changed only while the scope lives"]
pub struct SignalMaskScope {
    #[cfg(unix)]
    previous: libc::sigset_t,
    _not_send: std::marker::PhantomData<*const ()>,
}

#[cfg(unix)]
fn change_mask(how: libc::c_int) -> SignalMaskScope {
    let set = host_signal_set();
    // SAFETY: `set` is an initialized signal set and `previous` receives the
    // calling thread's mask, which `pthread_sigmask` fully initializes. The
    // call cannot fail for `SIG_BLOCK` or `SIG_UNBLOCK` with a valid set.
    let previous = unsafe {
        let mut previous = std::mem::zeroed::<libc::sigset_t>();
        libc::pthread_sigmask(how, &set, &mut previous);
        previous
    };
    SignalMaskScope {
        previous,
        _not_send: std::marker::PhantomData,
    }
}

impl Drop for SignalMaskScope {
    fn drop(&mut self) {
        #[cfg(unix)]
        // SAFETY: `previous` is the mask `pthread_sigmask` reported for this
        // thread; the scope is `!Send`, so it drops on that same thread.
        unsafe {
            libc::pthread_sigmask(libc::SIG_SETMASK, &self.previous, std::ptr::null_mut());
        }
    }
}

/// Block the host's signals on the calling thread until the returned scope
/// drops. For a host thread about to start threads ovstorage cannot reach
/// (a library's exporter or client thread): they inherit the blocked mask,
/// and the host thread gets its own mask back. A signal that arrives in the
/// meantime stays pending until the mask is restored. A no-op on Windows.
#[doc(hidden)]
pub fn block_host_signals_for_scope() -> SignalMaskScope {
    #[cfg(unix)]
    {
        change_mask(libc::SIG_BLOCK)
    }
    #[cfg(not(unix))]
    {
        SignalMaskScope {
            _not_send: std::marker::PhantomData,
        }
    }
}

/// Which of [`HOST_SIGNALS`] a host thread blocks, captured on that thread
/// with [`HostSignalMask::of_this_thread`].
#[doc(hidden)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostSignalMask {
    #[cfg(unix)]
    blocked: [bool; HOST_SIGNALS.len()],
}

impl HostSignalMask {
    /// The calling thread's choice for each host signal. Captured on a thread
    /// the host owns, before any ovstorage scope changes its mask.
    #[must_use]
    pub fn of_this_thread() -> Self {
        #[cfg(unix)]
        {
            // SAFETY: a null new-mask pointer only reads the calling thread's
            // mask into `current`, which `pthread_sigmask` fully initializes.
            let current = unsafe {
                let mut current = std::mem::zeroed::<libc::sigset_t>();
                libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut current);
                current
            };
            let mut blocked = [false; HOST_SIGNALS.len()];
            for (slot, &signal) in blocked.iter_mut().zip(HOST_SIGNALS) {
                // SAFETY: `current` is initialized and `signal` is valid.
                *slot = unsafe { libc::sigismember(&current, signal) } == 1;
            }
            Self { blocked }
        }
        #[cfg(not(unix))]
        {
            Self {}
        }
    }

    /// Give the calling thread this mask for the host signals until the
    /// returned scope drops: the ones the host blocks stay blocked, the rest
    /// are unblocked. Signals outside [`HOST_SIGNALS`] keep the thread's own
    /// setting. For host code (a Python callback) that runs on an ovstorage
    /// thread: it sees the host's own choice, a signal the host keeps blocked
    /// and pending (for `sigwait`) stays pending, and a process the code
    /// spawns inherits the host's choice, since a child inherits the mask of
    /// the thread that forks it. A no-op on Windows.
    pub fn apply_for_scope(&self) -> SignalMaskScope {
        #[cfg(unix)]
        {
            // SAFETY: both sets are initialized with `sigemptyset` before
            // `sigaddset` adds valid signal numbers; `previous` receives the
            // thread's mask from the first `pthread_sigmask`, which cannot fail
            // for `SIG_BLOCK` or `SIG_UNBLOCK` with a valid set.
            unsafe {
                let mut unblock = std::mem::zeroed::<libc::sigset_t>();
                libc::sigemptyset(&mut unblock);
                for (&blocked, &signal) in self.blocked.iter().zip(HOST_SIGNALS) {
                    if !blocked {
                        libc::sigaddset(&mut unblock, signal);
                    }
                }
                let mut previous = std::mem::zeroed::<libc::sigset_t>();
                libc::pthread_sigmask(libc::SIG_UNBLOCK, &unblock, &mut previous);
                let mut block = std::mem::zeroed::<libc::sigset_t>();
                libc::sigemptyset(&mut block);
                for (&blocked, &signal) in self.blocked.iter().zip(HOST_SIGNALS) {
                    if blocked {
                        libc::sigaddset(&mut block, signal);
                    }
                }
                libc::pthread_sigmask(libc::SIG_BLOCK, &block, std::ptr::null_mut());
                SignalMaskScope {
                    previous,
                    _not_send: std::marker::PhantomData,
                }
            }
        }
        #[cfg(not(unix))]
        {
            SignalMaskScope {
                _not_send: std::marker::PhantomData,
            }
        }
    }
}

/// Whether the calling thread blocks every signal in [`HOST_SIGNALS`].
/// Always `true` on Windows, which has no per-thread signal mask.
#[doc(hidden)]
#[must_use]
pub fn blocks_host_signals() -> bool {
    #[cfg(unix)]
    {
        // SAFETY: a null new-mask pointer only reads the calling thread's
        // mask into `current`, which `pthread_sigmask` fully initializes.
        unsafe {
            let mut current = std::mem::zeroed::<libc::sigset_t>();
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut current);
            HOST_SIGNALS
                .iter()
                .all(|&signal| libc::sigismember(&current, signal) == 1)
        }
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn a_blocking_thread_and_the_threads_it_starts_block_host_signals() {
        let (own, child) = std::thread::spawn(|| {
            block_host_signals_on_this_thread();
            let child = std::thread::spawn(blocks_host_signals).join().unwrap();
            (blocks_host_signals(), child)
        })
        .join()
        .unwrap();
        assert!(own);
        assert!(child);
    }

    #[test]
    fn scopes_restore_the_mask_they_found() {
        let observed = std::thread::spawn(|| {
            let mut observed = Vec::new();
            {
                let _blocked = block_host_signals_for_scope();
                observed.push(blocks_host_signals());
                observed.push(std::thread::spawn(blocks_host_signals).join().unwrap());
            }
            observed.push(blocks_host_signals());
            observed
        })
        .join()
        .unwrap();
        assert_eq!(observed, [true, true, false]);
    }

    fn blocked(signal: libc::c_int) -> bool {
        // SAFETY: a null new-mask pointer only reads the calling thread's mask.
        unsafe {
            let mut current = std::mem::zeroed::<libc::sigset_t>();
            libc::pthread_sigmask(libc::SIG_BLOCK, std::ptr::null(), &mut current);
            libc::sigismember(&current, signal) == 1
        }
    }

    #[test]
    fn a_host_mask_scope_adopts_the_host_choice_and_restores_the_thread() {
        let host = std::thread::spawn(|| {
            // The host blocks SIGTERM (to `sigwait` for it) and leaves SIGINT.
            // SAFETY: the set is initialized before the signal is added.
            unsafe {
                let mut set = std::mem::zeroed::<libc::sigset_t>();
                libc::sigemptyset(&mut set);
                libc::sigaddset(&mut set, libc::SIGTERM);
                libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
            }
            HostSignalMask::of_this_thread()
        })
        .join()
        .unwrap();
        let observed = std::thread::spawn(move || {
            block_host_signals_on_this_thread();
            let inside = {
                let _host = host.apply_for_scope();
                (blocked(libc::SIGINT), blocked(libc::SIGTERM))
            };
            (inside, blocks_host_signals())
        })
        .join()
        .unwrap();
        assert_eq!(observed, ((false, true), true));
    }

    #[test]
    fn a_thread_that_never_blocks_leaves_host_signals_deliverable() {
        assert!(!std::thread::spawn(blocks_host_signals).join().unwrap());
    }
}
