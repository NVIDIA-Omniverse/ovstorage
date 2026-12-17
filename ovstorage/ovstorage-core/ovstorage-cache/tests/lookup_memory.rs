// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Peak heap held by a cache hit, per hit kind.
//!
//! `Cache::lookup` is the hit behind every streaming and local-file read: the
//! caller gets the leased CAS path, never a body. Its checks (size, and the
//! SHA-256 when `verify_checksums_on_read` is set) must therefore cost memory
//! bounded by a chunk, not by the object. `Cache::get_entry` is the
//! `read_bytes` hit and buffers the body by contract; it is measured too, so
//! the bound below is shown to be one the accounting can actually fail.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::path::Path;

use ovstorage_cache::{Cache, CacheConfig, CacheOptions};

/// Large enough that a whole-blob read dwarfs any per-hit bookkeeping.
const OBJECT_BYTES: usize = 32 << 20;
/// Well below the object: room for SQLite, paths and a chunk buffer.
const HIT_BOUND_BYTES: isize = 1 << 20;
const TARGET: &str = "file://large";

thread_local! {
    /// Live and peak bytes for THIS thread only. The harness runs tests
    /// concurrently, and every lookup and get_entry here is synchronous on the
    /// test's own thread, so per-thread accounting is exact. `const` init keeps
    /// the TLS slot from allocating on first touch, which would re-enter the
    /// allocator.
    static LIVE_BYTES: Cell<isize> = const { Cell::new(0) };
    static PEAK_BYTES: Cell<isize> = const { Cell::new(0) };
}

/// `try_with` rather than `with`: during thread teardown the TLS slot may
/// already be destroyed, and panicking inside the global allocator would abort.
fn account(delta: isize) {
    let _ = LIVE_BYTES.try_with(|live| {
        let now = live.get() + delta;
        live.set(now);
        let _ = PEAK_BYTES.try_with(|peak| peak.set(peak.get().max(now)));
    });
}

struct Accounting;

// SAFETY: every method forwards to `System` unchanged; the counters are the
// only added behaviour and touch no allocator state.
unsafe impl GlobalAlloc for Accounting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        account(layout.size() as isize);
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        account(-(layout.size() as isize));
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        account(new_size as isize - layout.size() as isize);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOCATOR: Accounting = Accounting;

/// Run `f` and return its result with the most heap it held above the
/// starting point at any moment.
fn peak_during<T>(f: impl FnOnce() -> T) -> (T, isize) {
    let baseline = LIVE_BYTES.with(Cell::get);
    PEAK_BYTES.with(|peak| peak.set(baseline));
    let value = f();
    (value, PEAK_BYTES.with(Cell::get) - baseline)
}

/// A cache under `dir` holding one `OBJECT_BYTES` object at [`TARGET`],
/// reopened so the hit starts from a fresh handle as a new process would.
fn filled_cache(dir: &Path, verify_checksums_on_read: bool) -> Cache {
    let config = CacheConfig {
        cache_root: dir.join("cache"),
    };
    let options = CacheOptions {
        verify_checksums_on_read,
        ..CacheOptions::default()
    };
    let body: Vec<u8> = (0..OBJECT_BYTES).map(|i| (i % 251) as u8).collect();
    Cache::open_with_options(config.clone(), options.clone())
        .unwrap()
        .put(TARGET, &body)
        .unwrap();
    Cache::open_with_options(config, options).unwrap()
}

#[test]
fn lookup_hit_does_not_read_the_blob_into_memory() {
    for verify_checksums_on_read in [false, true] {
        let temp = tempfile::tempdir().unwrap();
        let cache = filled_cache(temp.path(), verify_checksums_on_read);
        let (lookup, peak) = peak_during(|| cache.lookup(TARGET).unwrap());
        let lookup = lookup.expect("the filled target hits");
        assert_eq!(lookup.entry.size, OBJECT_BYTES as u64);
        assert!(lookup.lease.is_some(), "a hit carries its lease");
        assert!(
            peak < HIT_BOUND_BYTES,
            "verify_checksums_on_read={verify_checksums_on_read}: a lookup hit on a \
             {OBJECT_BYTES}-byte object held {peak} bytes of heap"
        );
    }
}

#[test]
fn get_entry_hit_buffers_the_body_once() {
    // The `read_bytes` hit: the body is what the caller asked for.
    let temp = tempfile::tempdir().unwrap();
    let cache = filled_cache(temp.path(), true);
    let (object, peak) = peak_during(|| cache.get_entry(TARGET).unwrap());
    let object = object.expect("the filled target hits");
    assert_eq!(object.bytes.len(), OBJECT_BYTES);
    assert!(
        peak >= OBJECT_BYTES as isize,
        "the accounting must see a whole-body read, or the lookup bound proves nothing; \
         peak was {peak} bytes"
    );
    assert!(
        peak < OBJECT_BYTES as isize + HIT_BOUND_BYTES,
        "a read_bytes hit buffers the body once, verification included; peak was {peak} bytes"
    );
}
