// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A cache root has exactly one index, at `<cache_root>/ovcache-1/state/`.
//!
//! - Two processes that open one `cache_root` write and read through that one
//!   index: each serves what the other published, and an eviction in one
//!   honours a lease the other holds, because both read the same counts.
//!
//! The first test spawns this test binary as its second process. A fork
//! briefly holds copies of every descriptor the parent has open, so the test
//! lives in a binary of its own rather than beside tests that assert on locks.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use ovstorage_cache::{Cache, CacheConfig, CacheOptions};

/// Environment variable that turns [`second_process`] from a no-op into the
/// second process, naming the cache root it opens.
const CHILD_CACHE_ROOT: &str = "OVSTORAGE_CACHE_TEST_ONE_ROOT_CACHE_ROOT";
/// What the second process prints once every check it makes has passed.
const CHILD_REPORT: &str = "ovstorage-cache-one-root-child: done";
/// Bound on the second process starting, doing its work and exiting.
const CHILD_WAIT: Duration = Duration::from_secs(60);

const PARENT_TARGET: &str = "file://published-by-the-first-process";
const PARENT_BODY: &[u8] = b"published by the first process, leased while the second evicts";
const CHILD_TARGET: &str = "file://published-by-the-second-process";
const CHILD_BODY: &[u8] = b"published by the second process";
const UNLEASED_TARGET: &str = "file://published-and-not-leased";
const UNLEASED_BODY: &[u8] = b"published by the second process, leased by no one";

/// Every `index.sqlite` under `root`, at any depth.
fn index_databases(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(&dir).unwrap() {
            let entry = entry.unwrap();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                pending.push(entry.path());
            } else if entry.file_name() == "index.sqlite" {
                found.push(entry.path());
            }
        }
    }
    found.sort();
    found
}

/// Read `pipe` to EOF on a thread of its own, so the child never blocks on a
/// full pipe while it is being waited on.
fn drain(pipe: Option<impl Read + Send + 'static>) -> JoinHandle<String> {
    let mut pipe = pipe.expect("a piped child stream");
    std::thread::spawn(move || {
        let mut text = String::new();
        let _ = pipe.read_to_string(&mut text);
        text
    })
}

/// The second process's half of
/// [`two_processes_write_and_read_through_one_index`]; a no-op unless that test
/// started this binary for it.
///
/// It serves the first process's target, publishes one of its own and leases
/// it, and publishes a third entry it does not lease. Then a second handle
/// opens the root with a one-byte budget, so its open evicts every blob no
/// lease holds: the unleased entry goes, which shows the eviction pass ran.
/// The first process's blob is leased by the first process, and survives
/// only if this process sees that lease: both read the same index. The
/// process then exits cleanly.
#[test]
fn second_process() {
    let Some(cache_root) = std::env::var_os(CHILD_CACHE_ROOT) else {
        return;
    };
    let config = CacheConfig::new(cache_root);
    let cache = Cache::open(config.clone()).expect("second process: open");
    let hit = cache
        .lookup(PARENT_TARGET)
        .expect("second process: lookup")
        .expect("second process: the first process's entry is a hit");
    assert_eq!(
        fs::read(&hit.entry.path).expect("second process: read the leased blob"),
        PARENT_BODY,
        "second process: the first process's target serves its bytes"
    );
    drop(hit);
    let put = cache
        .put_and_lease(CHILD_TARGET, CHILD_BODY)
        .expect("second process: publish");
    assert!(put.lease.is_some(), "second process: its own lease");
    let unleased = cache
        .put(UNLEASED_TARGET, UNLEASED_BODY)
        .expect("second process: publish an entry nothing leases");

    let evicter = Cache::open_with_options(
        config,
        CacheOptions {
            max_bytes: Some(1),
            ..CacheOptions::default()
        },
    )
    .expect("second process: open with a one-byte budget");
    assert!(
        evicter
            .entry(UNLEASED_TARGET)
            .expect("second process: read the unleased row")
            .is_none()
            && !unleased.path.exists(),
        "second process: the open's eviction pass must remove the entry no lease \
         holds, or it did not run"
    );
    assert_eq!(
        evicter.status().expect("second process: status").entries,
        2,
        "second process: an eviction must keep both leased entries, the first \
         process's lease included"
    );
    println!("{CHILD_REPORT}");
}

#[test]
fn two_processes_write_and_read_through_one_index() {
    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig::new(temp.path().join("cache"));
    let cache = Cache::open(config.clone()).unwrap();
    cache.put(PARENT_TARGET, PARENT_BODY).unwrap();
    let held = cache
        .lookup(PARENT_TARGET)
        .unwrap()
        .expect("the first process's own entry");
    assert!(held.lease.is_some());

    let mut child = Command::new(std::env::current_exe().expect("this test binary's path"))
        .args([
            "second_process",
            "--exact",
            "--test-threads=1",
            "--nocapture",
        ])
        .env(CHILD_CACHE_ROOT, &config.cache_root)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the second process");
    let stdout = drain(child.stdout.take());
    let stderr = drain(child.stderr.take());
    let deadline = Instant::now() + CHILD_WAIT;
    let status = loop {
        if let Some(status) = child.try_wait().expect("poll the second process") {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("the second process did not exit within {CHILD_WAIT:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let stdout = stdout.join().expect("second process stdout");
    let stderr = stderr.join().expect("second process stderr");
    assert!(
        status.success() && stdout.contains(CHILD_REPORT),
        "the second process failed: {status:?}\n--- stdout\n{stdout}\n--- stderr\n{stderr}"
    );

    assert_eq!(
        fs::read(&held.entry.path).unwrap(),
        PARENT_BODY,
        "the second process's eviction must keep the blob this process leases"
    );
    assert_eq!(
        cache.get(CHILD_TARGET).unwrap().as_deref(),
        Some(CHILD_BODY),
        "this process must serve what the second process published"
    );
    assert_eq!(cache.status().unwrap().entries, 2);
    assert_eq!(
        index_databases(&config.cache_root),
        vec![config.state_dir().join("index.sqlite")],
        "the root holds one index, under its state dir"
    );
}
