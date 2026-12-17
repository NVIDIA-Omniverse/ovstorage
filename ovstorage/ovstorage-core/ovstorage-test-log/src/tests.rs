// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::sync::{Arc, Barrier};

use tracing::Level;

use super::{ProcessLogs, ThreadLogs, capture, installed_before_main};

/// One callsite shared by every thread in a test, so all of them race over a
/// single cached interest.
fn shared_callsite(owner: usize, round: usize) {
    tracing::warn!(target: "ovstorage.test_log", owner, round, "shared callsite");
}

#[test]
fn the_subscriber_is_installed_before_main() {
    assert!(
        installed_before_main(),
        "the static constructor must publish the capture subscriber before any test runs"
    );
}

#[test]
fn a_capture_records_this_threads_events_by_level() {
    let logs = ThreadLogs::start();
    tracing::warn!(target: "ovstorage.test_log", marker = "w", "warned");
    tracing::info!(target: "ovstorage.test_log", marker = "i", "informed");
    assert_eq!(logs.matching(Level::WARN, "marker=\"w\"").len(), 1);
    assert!(logs.matching(Level::WARN, "marker=\"i\"").is_empty());
    assert_eq!(logs.lines().len(), 2);
    let warned = &logs.events_at(Level::WARN)[0];
    assert_eq!(warned.target(), "ovstorage.test_log");
    assert_eq!(warned.message(), Some("warned"));
    assert_eq!(warned.field("marker"), Some("\"w\""));
    assert_eq!(warned.field_text("marker"), Some("w"));
    assert_eq!(
        warned.rendered(),
        "WARN ovstorage.test_log message=warned marker=\"w\""
    );
}

#[test]
fn an_event_carries_the_fields_of_its_spans() {
    let logs = ThreadLogs::start();
    let outer = tracing::info_span!("outer", connection = 7, url = tracing::field::Empty);
    outer.record("url", "late-filled");
    let _outer = outer.enter();
    let _inner = tracing::info_span!("inner", attempt = 2).entered();
    tracing::warn!(target: "ovstorage.test_log", "inside");
    let event = &logs.events()[0];
    assert_eq!(
        event.span_fields(),
        [
            ("attempt", "2".to_string()),
            ("connection", "7".to_string()),
            ("url", "\"late-filled\"".to_string()),
        ]
    );
    assert!(
        event
            .rendered()
            .ends_with("attempt=2 connection=7 url=\"late-filled\"")
    );
}

#[test]
fn dropping_the_capture_stops_recording() {
    let logs = ThreadLogs::start();
    tracing::warn!(target: "ovstorage.test_log", "recorded");
    assert_eq!(logs.lines().len(), 1);
    drop(logs);
    assert!(
        super::THREAD_RECORDING.with(|slot| slot.borrow().is_none()),
        "the drop must leave this thread without a recording"
    );
    let again = ThreadLogs::start();
    assert!(again.lines().is_empty(), "a new capture starts empty");
}

#[test]
fn a_shared_recording_outlives_the_capture_but_stops_recording_with_it() {
    let logs = ThreadLogs::start();
    let recording = logs.recording();
    tracing::warn!(target: "ovstorage.test_log", "while live");
    drop(logs);
    tracing::warn!(target: "ovstorage.test_log", "after the drop");
    assert_eq!(recording.lines().len(), 1);
    assert_eq!(recording.events()[0].message(), Some("while live"));
}

#[test]
#[should_panic(expected = "already has a live ThreadLogs")]
fn a_nested_capture_on_one_thread_is_refused() {
    let _outer = ThreadLogs::start();
    let _inner = ThreadLogs::start();
}

/// Compiles only while `ThreadLogs` is `!Send`. Whether a type is `Send` is
/// decided by the compiler, so no runtime test can check it; this witness
/// fails the build instead: two blanket impls apply to a `Send` type, so
/// naming the item through the trait is ambiguous exactly then ("type
/// annotations needed" on `ThreadLogsMustNotBeSend`).
#[test]
fn the_thread_handle_stays_on_its_thread() {
    trait ThreadLogsMustNotBeSend<SendMarker> {
        fn thread_logs_stays_on_its_thread() {}
    }
    impl<T: ?Sized> ThreadLogsMustNotBeSend<()> for T {}
    impl<T: ?Sized + Send> ThreadLogsMustNotBeSend<u8> for T {}
    <ThreadLogs as ThreadLogsMustNotBeSend<_>>::thread_logs_stays_on_its_thread();
}

#[test]
fn capture_returns_the_bodys_result_and_events() {
    let (out, events) = capture(|| {
        tracing::warn!(target: "ovstorage.test_log", "inside the body");
        42
    });
    assert_eq!(out, 42);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].message(), Some("inside the body"));
}

#[test]
fn a_thread_capture_ignores_other_threads_and_a_process_capture_does_not() {
    let process = ProcessLogs::start();
    let thread = ThreadLogs::start();
    std::thread::spawn(|| {
        tracing::warn!(target: "ovstorage.test_log", marker = "elsewhere", "other thread");
    })
    .join()
    .unwrap();
    assert!(thread.matching(Level::WARN, "elsewhere").is_empty());
    assert_eq!(process.matching(Level::WARN, "elsewhere").len(), 1);
    drop(process);
}

/// The class the crate exists for, made deterministic: a thread with no
/// capture hits a callsite first, and a capture started afterwards on
/// another thread still sees that callsite's events.
#[test]
fn a_callsite_first_hit_by_an_uncaptured_thread_is_still_captured() {
    fn probe(sighting: &str) {
        tracing::debug!(target: "ovstorage.test_log", sighting, "first-hit probe");
    }
    std::thread::spawn(|| probe("uncaptured")).join().unwrap();
    let logs = ThreadLogs::start();
    probe("captured");
    assert_eq!(
        logs.matching(Level::DEBUG, "sighting=\"captured\"").len(),
        1
    );
}

/// Many captures start, emit and drop concurrently on one callsite while
/// uncaptured threads hit it too. Every capture sees exactly its own event,
/// every round.
#[test]
fn parallel_captures_each_see_exactly_their_own_events() {
    run_parallel_captures(16, 4, 200);
}

fn run_parallel_captures(capturing: usize, noisy: usize, rounds: usize) {
    let start = Arc::new(Barrier::new(capturing + noisy));
    let mut threads = Vec::new();
    for owner in 0..noisy {
        let start = Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            start.wait();
            for round in 0..rounds {
                shared_callsite(usize::MAX - owner, round);
            }
        }));
    }
    for owner in 0..capturing {
        let start = Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            start.wait();
            for round in 0..rounds {
                let logs = ThreadLogs::start();
                shared_callsite(owner, round);
                let events = logs.events();
                assert_eq!(
                    events.len(),
                    1,
                    "owner {owner} round {round} must record exactly its own event, got {events:#?}"
                );
                assert_eq!(events[0].field("owner"), Some(owner.to_string().as_str()));
                assert_eq!(events[0].field("round"), Some(round.to_string().as_str()));
            }
        }));
    }
    for thread in threads {
        thread.join().expect("a capturing thread failed");
    }
}

const STARTUP_CHILD: &str = "OVSTORAGE_TEST_LOG_STARTUP_CHILD";

macro_rules! sixteen_callsites {
    ($site:expr, $base:expr) => {
        match $site % 16 {
            0 => tracing::warn!(target: "ovstorage.test_log", site = $base),
            1 => tracing::warn!(target: "ovstorage.test_log", site = $base + 1),
            2 => tracing::warn!(target: "ovstorage.test_log", site = $base + 2),
            3 => tracing::warn!(target: "ovstorage.test_log", site = $base + 3),
            4 => tracing::warn!(target: "ovstorage.test_log", site = $base + 4),
            5 => tracing::warn!(target: "ovstorage.test_log", site = $base + 5),
            6 => tracing::warn!(target: "ovstorage.test_log", site = $base + 6),
            7 => tracing::warn!(target: "ovstorage.test_log", site = $base + 7),
            8 => tracing::warn!(target: "ovstorage.test_log", site = $base + 8),
            9 => tracing::warn!(target: "ovstorage.test_log", site = $base + 9),
            10 => tracing::warn!(target: "ovstorage.test_log", site = $base + 10),
            11 => tracing::warn!(target: "ovstorage.test_log", site = $base + 11),
            12 => tracing::warn!(target: "ovstorage.test_log", site = $base + 12),
            13 => tracing::warn!(target: "ovstorage.test_log", site = $base + 13),
            14 => tracing::warn!(target: "ovstorage.test_log", site = $base + 14),
            _ => tracing::warn!(target: "ovstorage.test_log", site = $base + 15),
        }
    };
}

/// One of 256 distinct callsites, each with its own cached interest, so a
/// startup race has 256 chances to strand one.
fn distinct_callsite(site: usize) {
    match site / 16 {
        0 => sixteen_callsites!(site, 0),
        1 => sixteen_callsites!(site, 16),
        2 => sixteen_callsites!(site, 32),
        3 => sixteen_callsites!(site, 48),
        4 => sixteen_callsites!(site, 64),
        5 => sixteen_callsites!(site, 80),
        6 => sixteen_callsites!(site, 96),
        7 => sixteen_callsites!(site, 112),
        8 => sixteen_callsites!(site, 128),
        9 => sixteen_callsites!(site, 144),
        10 => sixteen_callsites!(site, 160),
        11 => sixteen_callsites!(site, 176),
        12 => sixteen_callsites!(site, 192),
        13 => sixteen_callsites!(site, 208),
        14 => sixteen_callsites!(site, 224),
        _ => sixteen_callsites!(site, 240),
    }
}

/// The failure this crate replaces happened at process start: the first
/// capture raced sibling tests registering callsites. Each child process
/// starts with every callsite unregistered and races them again: uncaptured
/// threads register 256 callsites while capturing threads start, then every
/// capturing thread emits each callsite and must record all of them.
#[test]
fn captures_racing_process_startup_see_their_events() {
    let exe = std::env::current_exe().expect("the test binary's path");
    for run in 0..50 {
        let output = std::process::Command::new(&exe)
            .args(["--exact", "tests::startup_race_child", "--include-ignored"])
            .env(STARTUP_CHILD, "1")
            .output()
            .expect("the child test binary runs");
        assert!(
            output.status.success(),
            "child run {run} failed:\n{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        assert!(
            String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "child run {run} did not run the race:\n{}",
            String::from_utf8_lossy(&output.stdout),
        );
    }
}

#[test]
#[ignore = "run in a fresh process by captures_racing_process_startup_see_their_events"]
fn startup_race_child() {
    if std::env::var_os(STARTUP_CHILD).is_none() {
        return;
    }
    const SITES: usize = 256;
    const NOISY: usize = 8;
    const CAPTURING: usize = 4;
    let start = Arc::new(Barrier::new(NOISY + CAPTURING));
    let mut threads = Vec::new();
    for offset in 0..NOISY {
        let start = Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            start.wait();
            for site in 0..SITES {
                distinct_callsite((site + offset * 32) % SITES);
            }
        }));
    }
    for _ in 0..CAPTURING {
        let start = Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            start.wait();
            let logs = ThreadLogs::start();
            for site in 0..SITES {
                distinct_callsite(site);
            }
            let recorded = logs.events().len();
            assert_eq!(recorded, SITES, "every callsite must reach the capture");
        }));
    }
    for thread in threads {
        thread.join().expect("a startup thread failed");
    }
}
