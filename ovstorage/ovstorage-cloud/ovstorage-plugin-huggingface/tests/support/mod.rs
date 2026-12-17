// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared fixtures for the Hugging Face plugin's integration tests.
//!
//! `ScriptedHttpServer` (from `ovstorage-plugin-test`) covers almost every
//! flow; the one thing it cannot script is a response that must reference the
//! server's OWN origin — the Hub's `Link: <…>; rel="next"` pagination header,
//! which the plugin refuses to follow off the configured endpoint. The
//! [`LinkedHubServer`] here binds first, so each page's `Link` target can be
//! spelled against the live address.
//!
//! [`mock_hub`] is the route-scripted mock Hub (plus an off-origin store)
//! the layer-level suites drive, with the connection and capture helpers
//! around it. [`mock_cas`] is the Xet content store a Storage Bucket write
//! uploads to through hf-xet, serving that client's route table on its own
//! runtime. [`repo_hub`] holds the repository routes, the commit answers in
//! the shapes the Hub gives them, and the capture queries a suite of
//! commit-backed operations reads the wire with. [`mock_events`] is the Hub a
//! Storage Bucket watch follows: it serves the bucket's change feed as a
//! response it keeps open and writes frames to as a test scripts them.
//!
//! [`large_run`] bounds how many tests of one binary move a stream past a
//! repository write's read-ahead at once, and keeps what they free from
//! staying resident.

#![allow(dead_code)] // each test binary uses a subset

pub mod mock_cas;
pub mod mock_events;
pub mod mock_hub;
pub mod repo_hub;

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::thread;

/// How many tests of one binary may move a stream past the read-ahead at
/// once. Each holds its payload, the mock store's copy of it and hf-xet's
/// buffers; libtest would otherwise run as many as the runner has cores.
const LARGE_RUNS_AT_ONCE: usize = 4;
static LARGE_RUNS: tokio::sync::Semaphore = tokio::sync::Semaphore::const_new(LARGE_RUNS_AT_ONCE);

/// Wait for a turn to run a test that uploads through the mock store. The
/// permit is released when it drops, on a panic too.
pub async fn large_run() -> tokio::sync::SemaphorePermit<'static> {
    return_large_blocks_when_freed();
    LARGE_RUNS
        .acquire()
        .await
        .expect("the semaphore is never closed")
}

/// Keep the allocator from holding on to the blocks a large run frees, so
/// the binary's resident size follows the runs under way and not the runs
/// that have ended.
///
/// glibc serves a block of 128 KiB or more from a mapping of its own and
/// returns it to the system when it is freed, until the first such block is
/// freed. From then on it raises that size, up to 32 MiB, serves the blocks
/// below it from per-thread arenas, and trims an arena only past twice that
/// size. libtest runs every test on a thread of its own, so the megabyte
/// chunks and payloads each large run frees stay resident in as many arenas
/// as threads have run. Setting the two sizes turns the adaptation off for
/// the process. It is done once, by the first large run to ask for a turn,
/// and only where the allocator is glibc's.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn return_large_blocks_when_freed() {
    use std::ffi::c_int;

    /// `M_TRIM_THRESHOLD` and `M_MMAP_THRESHOLD` of glibc's `malloc.h`.
    const M_TRIM_THRESHOLD: c_int = -1;
    const M_MMAP_THRESHOLD: c_int = -3;
    /// The size both start at: 128 KiB.
    const INITIAL_THRESHOLD_BYTES: c_int = 128 * 1024;

    unsafe extern "C" {
        fn mallopt(param: c_int, value: c_int) -> c_int;
    }

    static FIXED: std::sync::Once = std::sync::Once::new();
    FIXED.call_once(|| {
        // SAFETY: `mallopt` takes two integers and no pointer, and glibc
        // accepts these two parameters at any time, from any thread.
        unsafe {
            mallopt(M_MMAP_THRESHOLD, INITIAL_THRESHOLD_BYTES);
            mallopt(M_TRIM_THRESHOLD, INITIAL_THRESHOLD_BYTES);
        }
    });
}

#[cfg(not(all(target_os = "linux", target_env = "gnu")))]
fn return_large_blocks_when_freed() {}

/// One scripted page: the JSON body, and whether the response carries a
/// `Link: rel="next"` header pointing at `{endpoint}{next_path}`.
pub struct LinkedPage {
    pub body: String,
    pub next_path: Option<String>,
}

/// Sequential loopback server whose `Link` headers reference its own origin.
/// Answers one request per connection (`Connection: close`) so the ordinal
/// script cannot be defeated by keep-alive reuse.
pub struct LinkedHubServer {
    endpoint: String,
    requests: Arc<Mutex<Vec<String>>>,
}

impl LinkedHubServer {
    pub fn spawn(pages: Vec<LinkedPage>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let endpoint = format!("http://{}", listener.local_addr().expect("local addr"));
        let requests: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        let origin = endpoint.clone();
        thread::spawn(move || {
            for page in pages {
                let Ok((mut stream, _)) = listener.accept() else {
                    return;
                };
                // Read the request head; the tree/commits requests these
                // pages script are bodyless GETs.
                let mut raw = Vec::new();
                let mut buf = [0u8; 1024];
                while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buf) {
                        Ok(0) => break,
                        Ok(n) => raw.extend_from_slice(&buf[..n]),
                        Err(_) => return,
                    }
                }
                seen.lock()
                    .expect("request log")
                    .push(String::from_utf8_lossy(&raw).into_owned());
                let link_header = page
                    .next_path
                    .as_deref()
                    .map(|path| format!("Link: <{origin}{path}>; rel=\"next\"\r\n"))
                    .unwrap_or_default();
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n{link_header}\
                     Content-Length: {}\r\nConnection: close\r\n\r\n{}",
                    page.body.len(),
                    page.body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Self { endpoint, requests }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("request log").clone()
    }

    pub fn hits(&self) -> usize {
        self.requests.lock().expect("request log").len()
    }
}
