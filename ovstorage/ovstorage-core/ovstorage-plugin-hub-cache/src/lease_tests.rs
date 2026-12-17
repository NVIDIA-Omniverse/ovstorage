// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A held delegate's hub lease across a reconnect (`src/lease.rs`).
//!
//! The fake hub releases every lease a connection held when it ends, as the
//! real hub does, and [`FakeHub::drop_connections`] ends them all while the
//! hub keeps listening. [`FakeHub::evict_unleased`] is the eviction pressure:
//! it reclaims every entry no client holds. Without a re-acquired lease the
//! held delegate's entry is one of them.
//!
//! [`FakeHub::drop_connections`]: ovstorage_hub_client::fake::FakeHub::drop_connections
//! [`FakeHub::evict_unleased`]: ovstorage_hub_client::fake::FakeHub::evict_unleased

use std::sync::Arc;
use std::time::Duration;

use ovstorage_hub_client::{KeyScheme, ReadOpen, hub_key};
use ovstorage_plugin::*;
use ovstorage_test_log::ThreadLogs;

use crate::testing::{CONTENT, TestRecorder, collect, expected_key, fixture, read_request};

const LEASE_LOST_TOTAL: &str = "ovstorage_hub_cache_lease_lost_total";

/// How long a test waits for the re-acquisition the lease keeper runs in the
/// background. It finishes in milliseconds; the bound only keeps a broken
/// keeper from hanging the test.
const SETTLE: Duration = Duration::from_secs(20);

const ADDRESS: &str = crate::testing::ADDRESS;

/// Polls `ready` until it holds, panicking naming `what` after [`SETTLE`].
async fn settle(what: &str, mut ready: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + SETTLE;
    while !ready() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

/// Fills the fixture's object and returns a delegate from the hit that
/// follows: the hub's file, under a lease.
async fn held_hit(fx: &crate::testing::Fixture) -> LocalDelegate {
    collect(fx.wrapper.read(read_request(ADDRESS), None).await.unwrap()).await;
    fx.wrapper.client.quiesce().await;
    let held = fx
        .wrapper
        .materialize(read_request(ADDRESS), None)
        .await
        .unwrap();
    assert_eq!(
        fx.probe.reads.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "setup: the delegate comes from a hub hit"
    );
    assert!(held.guard.is_some(), "a hub hit's delegate is pinned");
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
    fx.hub.wait_for_open_handles(1).await;
    held
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn held_delegate_lease_is_reacquired_after_reconnect() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let identity = std::fs::metadata(&held.path).unwrap();
    // Something for the eviction to take, so it is seen to bite.
    let unleased = fx.hub.seed_entry("unleased", "bin", b"nobody holds this");
    let opens_before = fx.hub.counters().opens_for_read;

    // The connection ends, and the hub releases the delegate's lease with it.
    fx.hub.drop_connections();
    settle("the held delegate's lease to be re-acquired", || {
        fx.hub.counters().opens_for_read > opens_before && fx.hub.open_handles() == 1
    })
    .await;

    assert_eq!(fx.hub.evict_unleased(), 1, "only the unleased entry goes");
    assert!(!unleased.exists());
    assert_eq!(
        std::fs::read(&held.path).unwrap(),
        CONTENT,
        "the held delegate's bytes must be unchanged after a reconnect and eviction"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        let now = std::fs::metadata(&held.path).unwrap();
        assert_eq!((now.dev(), now.ino()), (identity.dev(), identity.ino()));
    }
    #[cfg(not(unix))]
    let _ = identity;

    // Once the delegate drops, its re-acquired lease is released.
    let path = held.path.clone();
    drop(held);
    fx.hub.wait_for_open_handles(0).await;
    assert_eq!(fx.hub.evict_unleased(), 1);
    assert!(!path.exists());
}

/// The serve between a hit's open and its pin can outlast the connection that
/// opened it. A lease already dropped by the hub when it is pinned is
/// re-acquired all the same, even with no watcher running yet to see the loss.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lease_the_hub_dropped_before_it_was_pinned_is_reacquired() {
    let fx = fixture(|_| {}).await;
    collect(fx.wrapper.read(read_request(ADDRESS), None).await.unwrap()).await;
    fx.wrapper.client.quiesce().await;
    let url = Url::parse(ADDRESS).unwrap();
    let key = hub_key(
        KeyScheme::Ovstorage,
        "local",
        &url,
        crate::testing::ETAG,
        None,
    )
    .expect("the etag keys");
    let opening = crate::removal::Opening::begin();
    let ReadOpen::Opened(handle) = fx
        .wrapper
        .client
        .open_for_read(&key.key, &key.provider, &key.extension)
        .await
        .unwrap()
    else {
        panic!("setup: the filled entry opens");
    };
    let path = handle.path().to_path_buf();
    let meta = std::fs::metadata(&path).unwrap();

    // The connection ends between the open and the pin.
    fx.hub.drop_connections();
    settle("the opened lease to go stale", || !handle.is_live()).await;
    fx.hub.wait_for_open_handles(0).await;
    let opens_before = fx.hub.counters().opens_for_read;

    let fingerprint = crate::lease::Fingerprint::collect(
        &fx.wrapper.fs,
        std::time::Duration::from_secs(5),
        crate::lease::SlotWait::FailFast(None),
        &path,
        &meta,
    )
    .await;
    let claim = opening.pin(&handle).expect("no removal ran since the open");
    let lease = fx.wrapper.leases.pin(handle, claim, &key, fingerprint);
    settle("the stale lease to be re-acquired", || {
        fx.hub.counters().opens_for_read > opens_before && fx.hub.open_handles() == 1
    })
    .await;
    assert_eq!(
        fx.hub.evict_unleased(),
        0,
        "the re-acquired lease pins the entry"
    );
    assert_eq!(std::fs::read(&path).unwrap(), CONTENT);

    drop(lease);
    fx.hub.wait_for_open_handles(0).await;
}

/// A reconnect with more held delegates than the cache filesystem has slots
/// re-acquires every lease: the keeper bounds how many it proves at once and
/// waits for a slot rather than giving a lease up when they are all taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnect_with_more_held_leases_than_filesystem_slots_reacquires_them_all() {
    const HELD: usize = 40;
    let fx = fixture(|_| {}).await;
    collect(fx.wrapper.read(read_request(ADDRESS), None).await.unwrap()).await;
    fx.wrapper.client.quiesce().await;
    let fs = Arc::new(crate::read::FsHealth::with_slots(2));
    let keeper = crate::lease::LeaseKeeper::new(
        fx.wrapper.client.clone(),
        Arc::clone(&fs),
        Arc::new(crate::read::DigestProofs::default()),
    );
    let url = Url::parse(ADDRESS).unwrap();
    let key = hub_key(
        KeyScheme::Ovstorage,
        "local",
        &url,
        crate::testing::ETAG,
        None,
    )
    .expect("the etag keys");
    let mut held = Vec::new();
    for _ in 0..HELD {
        let opening = crate::removal::Opening::begin();
        let ReadOpen::Opened(handle) = fx
            .wrapper
            .client
            .open_for_read(&key.key, &key.provider, &key.extension)
            .await
            .unwrap()
        else {
            panic!("setup: the filled entry opens");
        };
        let path = handle.path().to_path_buf();
        let meta = std::fs::metadata(&path).unwrap();
        let fingerprint = crate::lease::Fingerprint::collect(
            &fs,
            std::time::Duration::from_secs(5),
            crate::lease::SlotWait::FailFast(None),
            &path,
            &meta,
        )
        .await;
        let claim = opening.pin(&handle).expect("no removal runs");
        held.push(keeper.pin(handle, claim, &key, fingerprint));
    }
    fx.hub.wait_for_open_handles(HELD).await;
    let opens_before = fx.hub.counters().opens_for_read;

    fx.hub.drop_connections();
    settle("every held lease to be re-acquired", || {
        fx.hub.counters().opens_for_read >= opens_before + HELD as u64
            && fx.hub.open_handles() == HELD
    })
    .await;
    assert_eq!(
        fx.hub.evict_unleased(),
        0,
        "every re-acquired lease pins the entry"
    );

    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// A re-open that meets the entry mid-write by another client is an answer
/// that may change, not a loss: the keeper tries again on its backoff and
/// keeps the lease.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_write_on_reopen_is_retried_rather_than_lost() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let opens_before = fx.hub.counters().opens_for_read;

    fx.hub.answer_pending_write(&expected_key(), 1);
    fx.hub.drop_connections();
    settle("the lease to be re-acquired on a retry", || {
        fx.hub.counters().opens_for_read >= opens_before + 2 && fx.hub.open_handles() == 1
    })
    .await;
    assert_eq!(
        fx.hub.evict_unleased(),
        0,
        "the retried lease pins the entry"
    );
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);

    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// A lease whose re-open keeps meeting a mid-write entry is given up once
/// its attempts run out, rather than retried for ever, and the loss is
/// reported like any other: one warn and one count.
#[test]
fn a_reopen_that_stays_transient_is_lost_once_its_attempts_run_out() {
    // The recorder and the capture are scoped to this thread, so the runtime
    // is current-thread: the keeper's background task runs here too.
    let recorder = TestRecorder::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime builds");
    let warnings = {
        let capture = ThreadLogs::start();
        metrics::with_local_recorder(&recorder, || {
            rt.block_on(async {
                let fx = fixture(|_| {}).await;
                let held = held_hit(&fx).await;
                let opens_before = fx.hub.counters().opens_for_read;

                // Every re-open the keeper is allowed finds the entry
                // mid-write; the answers are queued before the connection
                // drops, so no timing decides which of them a re-open meets.
                fx.hub.answer_pending_write(&expected_key(), 5);
                fx.hub.drop_connections();
                settle("the lease to be lost after its last attempt", || {
                    recorder.total(LEASE_LOST_TOTAL) > 0
                })
                .await;
                // Past the backoff a sixth attempt would wait for (3.2 s):
                // none follows.
                tokio::time::sleep(Duration::from_secs(4)).await;
                assert_eq!(
                    fx.hub.counters().opens_for_read,
                    opens_before + 5,
                    "five attempts, then the lease is lost"
                );
                assert_eq!(fx.hub.open_handles(), 0);
                drop(held);
            });
        });
        capture.warnings()
    };

    assert_eq!(recorder.count(LEASE_LOST_TOTAL, &[]), 1);
    assert_eq!(
        warnings
            .iter()
            .filter(|message| message.contains("could not re-acquire a held delegate's lease"))
            .count(),
        1,
        "one warn names the lost lease: {warnings:?}"
    );
}

/// A hub that cannot be reached settles nothing: the keeper tries again
/// after the client's reconnect cooldown, so a hub that comes back within the
/// retry window gets the held delegate's lease back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hub_outage_within_the_retry_window_keeps_the_lease() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let opens_before = fx.hub.counters().opens_for_read;

    // The hub goes away: the first pass cannot reconnect.
    fx.hub.shutdown();
    fx.hub.wait_for_open_handles(0).await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while fx.hub.restart().await.is_err() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "setup: the hub restarts"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    settle("the lease to be re-acquired once the hub is back", || {
        fx.hub.counters().opens_for_read > opens_before && fx.hub.open_handles() == 1
    })
    .await;
    assert_eq!(
        fx.hub.evict_unleased(),
        0,
        "the re-acquired lease pins the entry"
    );
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);

    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// Every lease pinned stale during an outage starts a pass, but a pass only
/// tries the leases whose next attempt is due: an earlier held lease keeps its
/// whole retry window however many others arrive meanwhile, and comes back
/// with them once the hub does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stale_leases_pinned_during_an_outage_leave_an_earlier_leases_window_intact() {
    const LATE: usize = 6;
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let url = Url::parse(ADDRESS).unwrap();
    let key = hub_key(
        KeyScheme::Ovstorage,
        "local",
        &url,
        crate::testing::ETAG,
        None,
    )
    .expect("the etag keys");
    // Serves that opened their leases before the hub went away and register
    // them during the outage, already stale.
    let mut opened = Vec::new();
    for _ in 0..LATE {
        let opening = crate::removal::Opening::begin();
        let ReadOpen::Opened(handle) = fx
            .wrapper
            .client
            .open_for_read(&key.key, &key.provider, &key.extension)
            .await
            .unwrap()
        else {
            panic!("setup: the filled entry opens");
        };
        let meta = std::fs::metadata(handle.path()).unwrap();
        let fingerprint = crate::lease::Fingerprint::collect(
            &fx.wrapper.fs,
            Duration::from_secs(5),
            crate::lease::SlotWait::FailFast(None),
            handle.path(),
            &meta,
        )
        .await;
        opened.push((opening, handle, fingerprint));
    }

    fx.hub.shutdown();
    fx.hub.wait_for_open_handles(0).await;
    let mut late = Vec::new();
    for (opening, handle, fingerprint) in opened {
        // Each stale pin wakes the keeper for a pass of its own.
        let claim = opening.pin(&handle).expect("no removal runs");
        late.push(fx.wrapper.leases.pin(handle, claim, &key, fingerprint));
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    // Well inside the earlier lease's window (five attempts a 5 s cooldown
    // apart), though more passes than its attempts have run.
    tokio::time::sleep(Duration::from_secs(2)).await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while fx.hub.restart().await.is_err() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "setup: the hub restarts"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    settle("every lease to be re-acquired once the hub is back", || {
        fx.hub.open_handles() == LATE + 1
    })
    .await;
    assert_eq!(fx.hub.evict_unleased(), 0);
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);

    drop(late);
    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// Re-acquisition proves the reopened entry under the deadlines a serve uses.
/// With the cache filesystem latched as stalled, the keeper gives the lease
/// up, releasing what it reopened, instead of waiting on the mount.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stalled_cache_filesystem_loses_the_lease_instead_of_holding_up_the_keeper() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let before = fx.hub.counters();

    fx.wrapper.fs.note_stall();
    fx.hub.drop_connections();
    settle("the reopened lease to be given up", || {
        let now = fx.hub.counters();
        now.opens_for_read > before.opens_for_read
            && now.closes > before.closes
            && fx.hub.open_handles() == 0
    })
    .await;
    // Lost, so a later reconnect does not try it again.
    let after = fx.hub.counters();
    fx.hub.drop_connections();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(fx.hub.counters().opens_for_read, after.opens_for_read);
    drop(held);
}

#[test]
fn lease_reacquire_failure_is_reported() {
    // The recorder and the subscriber are both scoped to this thread, so the
    // runtime is current-thread: the keeper's background task runs here too.
    let recorder = TestRecorder::default();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("a current-thread runtime builds");
    let warnings = {
        let capture = ThreadLogs::start();
        metrics::with_local_recorder(&recorder, || {
            rt.block_on(async {
                let fx = fixture(|_| {}).await;
                let held = held_hit(&fx).await;

                // The reconnect finds the entry gone, as when the hub evicted
                // it in the moment nothing held it.
                fx.hub.answer_not_cached_once(&expected_key());
                fx.hub.drop_connections();
                settle("the lost lease to be reported", || {
                    recorder.total(LEASE_LOST_TOTAL) > 0
                })
                .await;

                // The decision the docs record: the delegate keeps reporting
                // pinned, and its path stays valid while the file is there.
                assert!(held.guard.is_some());
                assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
                // A later reconnect does not report the same lease again.
                fx.hub.drop_connections();
                fx.wrapper.client.quiesce().await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                drop(held);
            });
        });
        capture.warnings()
    };

    assert_eq!(recorder.count(LEASE_LOST_TOTAL, &[]), 1);
    assert_eq!(
        warnings
            .iter()
            .filter(|message| message.contains("could not re-acquire a held delegate's lease"))
            .count(),
        1,
        "one warn names the lost lease: {warnings:?}"
    );
}

/// No removal begins while a delegate of the entry is held in this process,
/// with its lease re-acquired or not: a read whose stat contradicts the
/// entry's length serves uncached, and the delegate's file stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_keeps_the_entry_a_reacquired_delegate_holds() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let opens_before = fx.hub.counters().opens_for_read;
    fx.hub.drop_connections();
    settle("the held delegate's lease to be re-acquired", || {
        fx.hub.counters().opens_for_read > opens_before && fx.hub.open_handles() == 1
    })
    .await;

    *fx.probe.stat_size.lock().unwrap() = Some(CONTENT.len() as u64 + 7);
    let result = fx.wrapper.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(result).await, CONTENT);
    fx.wrapper.client.quiesce().await;

    assert_eq!(fx.hub.counters().removes, 0, "no removal is asked for");
    assert_eq!(
        fx.hub.counters().opens_for_write,
        1,
        "and no refill after the first fill"
    );
    assert_eq!(
        fx.hub.committed_bytes(&expected_key()).as_deref(),
        Some(CONTENT),
        "the held entry stays"
    );
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
    fx.hub.wait_for_open_handles(1).await;
    assert_eq!(fx.hub.evict_unleased(), 0, "the delegate still pins it");

    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// Between a reconnect and the keeper's re-open, a held delegate's lease is
/// gone from the hub, so the hub would remove the entry under it. A repair
/// that finds a delegate of the key waiting for its lease leaves the entry in
/// place, and the keeper then re-acquires the lease on the same file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_leaves_an_entry_whose_delegate_awaits_its_lease() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let opens_before = fx.hub.counters().opens_for_read;

    // Four re-opens meet the entry mid-write; the keeper's fifth attempt
    // follows 1.6 s after the fourth, which is the window the read runs in.
    fx.hub.answer_pending_write(&expected_key(), 4);
    fx.hub.drop_connections();
    settle("four transient re-opens", || {
        fx.hub.counters().opens_for_read == opens_before + 4
    })
    .await;
    assert_eq!(fx.hub.open_handles(), 0, "setup: the lease is not yet back");

    *fx.probe.stat_size.lock().unwrap() = Some(CONTENT.len() as u64 + 7);
    let result = fx.wrapper.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(result).await, CONTENT);
    fx.wrapper.client.quiesce().await;
    assert_eq!(fx.hub.counters().removes, 0, "the entry is not removed");
    assert_eq!(
        fx.hub.counters().opens_for_read,
        opens_before + 5,
        "setup: the read ran before the keeper's last re-open"
    );

    settle("the held delegate's lease to be re-acquired", || {
        fx.hub.open_handles() == 1
    })
    .await;
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
    assert_eq!(fx.hub.evict_unleased(), 0, "the re-acquired lease pins it");

    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// Wrappers built separately share a hub but not a client, a connection or a
/// lease keeper. While wrapper A's held delegate waits for its keeper to
/// re-acquire the lease a lost connection dropped, the hub counts no holder
/// of the entry, so a removal wrapper B asked for would delete A's file. B's
/// repair leaves the entry in place, and A's keeper re-acquires the lease on
/// the same file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repair_by_another_wrapper_leaves_an_entry_whose_delegate_awaits_its_lease() {
    let fx = fixture(|_| {}).await;
    let held = held_hit(&fx).await;
    let probe_b = crate::testing::Probe::new();
    *probe_b.stat_size.lock().unwrap() = Some(CONTENT.len() as u64 + 7);
    let mut config = LayerConfig::new();
    config.insert(
        "endpoint".to_string(),
        ConfigValue::String(fx.hub.endpoint()),
    );
    let wrapper_b = crate::HubCacheWrapperFactory
        .build("hub-cache-b", &config, probe_b.clone())
        .expect("the second wrapper builds");
    let opens_before = fx.hub.counters().opens_for_read;

    // Only A held a connection, so only A loses one. Four re-opens meet the
    // entry mid-write; the keeper's fifth follows 1.6 s after the fourth,
    // which is the window B's read runs in.
    fx.hub.answer_pending_write(&expected_key(), 4);
    fx.hub.drop_connections();
    settle("four transient re-opens", || {
        fx.hub.counters().opens_for_read == opens_before + 4
    })
    .await;
    assert_eq!(fx.hub.open_handles(), 0, "setup: A's lease is not yet back");

    let result = wrapper_b.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(result).await, CONTENT);
    wrapper_b.client.quiesce().await;
    assert_eq!(
        fx.hub.counters().opens_for_read,
        opens_before + 5,
        "setup: B read before A's keeper re-opened"
    );
    assert_eq!(fx.hub.counters().removes, 0, "B does not remove the entry");
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);

    settle("A's lease to be re-acquired", || fx.hub.open_handles() == 1).await;
    assert_eq!(std::fs::read(&held.path).unwrap(), CONTENT);
    assert_eq!(fx.hub.evict_unleased(), 0, "the re-acquired lease pins it");

    drop(held);
    fx.hub.wait_for_open_handles(0).await;
}

/// A serve can open an entry, lose that connection, and finish its checks
/// before it pins its delegate. A repair that runs in between finds no
/// delegate pinned and removes the entry, and the hub, counting no holder,
/// deletes the file the serve checked; the repair's refill then commits
/// another file at the same path. The serve is refused its pin: it releases
/// the stale lease and the read is answered by the inner layer, never with
/// a delegate of a file it did not check.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serve_overtaken_by_a_removal_is_refused_its_pin() {
    let fx = fixture(|_| {}).await;
    let path = fx.hub.seed_entry(&expected_key(), "bin", CONTENT);
    let pause = fx.wrapper.pause_next_pin();

    let serve = fx.wrapper.read(read_request(ADDRESS), None);
    let repair = async {
        pause.reached.notified().await;
        // The serve has checked the entry and holds a lease the hub drops.
        let mut losses = fx.wrapper.client.connection_losses();
        fx.hub.drop_connections();
        losses.changed().await.unwrap();
        fx.hub.wait_for_open_handles(0).await;
        fx.wrapper.client.reconnect().await.unwrap();
        std::fs::write(&path, b"short").unwrap();
        let repaired = fx.wrapper.read(read_request(ADDRESS), None).await.unwrap();
        assert_eq!(collect(repaired).await, CONTENT);
        fx.wrapper.client.quiesce().await;
        assert_eq!(fx.hub.counters().removes, 1, "setup: the repair removes");
        assert_eq!(
            fx.hub.committed_bytes(&expected_key()).as_deref(),
            Some(CONTENT),
            "setup: the repair refilled the entry"
        );
        pause.resume.notify_one();
    };
    let (served, ()) = tokio::join!(serve, repair);
    let served = served.unwrap();
    assert!(
        !matches!(served, ReadResult::LocalDelegate(_)),
        "the overtaken serve publishes no delegate"
    );
    assert_eq!(collect(served).await, CONTENT);
    assert_eq!(
        fx.probe.reads.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the repair's refill and the refused serve read the origin"
    );
    fx.wrapper.client.quiesce().await;
    fx.hub.wait_for_open_handles(0).await;
}

/// Builds a wrapper of its own on `fx`'s hub, as a separate factory build
/// would: its own client, connection and lease keeper.
fn second_wrapper(
    fx: &crate::testing::Fixture,
    probe: Arc<crate::testing::Probe>,
    tweak: impl FnOnce(&mut LayerConfig),
) -> crate::HubCacheWrapper {
    let mut config = LayerConfig::new();
    config.insert(
        "endpoint".to_string(),
        ConfigValue::String(fx.hub.endpoint()),
    );
    tweak(&mut config);
    crate::HubCacheWrapperFactory
        .build("hub-cache-b", &config, probe)
        .expect("the second wrapper builds")
}

/// The client learns that the hub dropped a connection only after the hub
/// did, so a lease the client still reports live is no proof the hub kept the
/// entry. Wrapper A's serve pins on a runtime that has not run since the hub
/// dropped A's connection; wrapper B's repair removed the entry meanwhile and
/// refilled it with another file. A is refused its pin although its client
/// still reports the lease live.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_serve_unaware_its_connection_dropped_is_refused_its_pin_after_a_repair() {
    let fx = fixture(|_| {}).await;
    let path = fx.hub.seed_entry(&expected_key(), "bin", CONTENT);
    let wrapper_a = second_wrapper(&fx, crate::testing::Probe::new(), |_| {});
    let (reached, reached_rx) = std::sync::mpsc::channel::<()>();
    let (resume, resume_rx) = std::sync::mpsc::channel::<()>();
    *wrapper_a.pin_block.lock().unwrap() = Some(Box::new(move || {
        // Blocks the runtime's only thread, so A's connection task cannot
        // see the hub drop the connection before the pin.
        reached.send(()).unwrap();
        resume_rx.recv().unwrap();
    }));
    let serve = std::thread::spawn(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            let served = wrapper_a.materialize(read_request(ADDRESS), None).await;
            let answer = served.map(|delegate| delegate.path);
            wrapper_a.client.quiesce().await;
            answer.map_err(|error| error.code())
        })
    });
    tokio::task::spawn_blocking(move || reached_rx.recv().unwrap())
        .await
        .unwrap();

    fx.hub.drop_connections();
    fx.hub.wait_for_open_handles(0).await;
    std::fs::write(&path, b"short").unwrap();
    let repaired = fx.wrapper.read(read_request(ADDRESS), None).await.unwrap();
    assert_eq!(collect(repaired).await, CONTENT);
    fx.wrapper.client.quiesce().await;
    assert_eq!(fx.hub.counters().removes, 1, "setup: B removes the entry");
    assert_eq!(
        fx.hub.committed_bytes(&expected_key()).as_deref(),
        Some(CONTENT),
        "setup: B refilled it"
    );

    resume.send(()).unwrap();
    let served = tokio::task::spawn_blocking(move || serve.join().unwrap())
        .await
        .unwrap();
    assert!(
        matches!(served, Err(ErrorCode::Unsupported)),
        "A publishes no delegate and the inner layer answers: {served:?}"
    );
    fx.hub.wait_for_open_handles(0).await;
}

/// A Remove whose caller stopped waiting can still be acted on by the hub,
/// and so can one on a connection the client gave up on: the hub may hold
/// the frame. Until the hub answers it or closes that connection, no
/// delegate of the file is pinned in this process, by any wrapper, however
/// live its lease. Once the hub is done with it, delegates are served again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cancelled_removal_fences_the_file_until_the_hub_is_done_with_it() {
    let fx = fixture(|config| {
        config.insert("timeout_ms".to_string(), ConfigValue::Int(200));
    })
    .await;
    fx.hub.seed_entry(&expected_key(), "bin", b"short");
    let probe_b = crate::testing::Probe::new();
    *probe_b.stat_size.lock().unwrap() = Some(5);
    let wrapper_b = second_wrapper(&fx, probe_b.clone(), |_| {});
    let gate = fx.hub.hold_next_remove(&expected_key());
    let mut losses = fx.wrapper.client.connection_losses();

    // A finds the entry short, sends the Remove, and is cancelled while the
    // hub holds it.
    let token = CancellationToken::new();
    let read = fx.wrapper.read(read_request(ADDRESS), Some(token.clone()));
    let cancel = async {
        gate.reached().await;
        token.cancel();
    };
    let (read, ()) = tokio::join!(read, cancel);
    assert_eq!(
        read.err().map(|error| error.code()),
        Some(ErrorCode::Cancelled)
    );

    // B would serve the entry, but the Remove is unsettled.
    let refused = wrapper_b.materialize(read_request(ADDRESS), None).await;
    assert_eq!(
        refused.err().map(|error| error.code()),
        Some(ErrorCode::Unsupported)
    );
    // A's client gives up on the connection at its deadline; the hub still
    // holds the frame.
    losses.changed().await.unwrap();
    let refused = wrapper_b.materialize(read_request(ADDRESS), None).await;
    assert_eq!(
        refused.err().map(|error| error.code()),
        Some(ErrorCode::Unsupported)
    );
    assert_eq!(
        probe_b
            .materializes
            .load(std::sync::atomic::Ordering::SeqCst),
        2
    );
    assert_eq!(
        fx.hub.counters().removes,
        0,
        "setup: the hub holds the Remove"
    );

    gate.release();
    fx.hub
        .wait_for("the held Remove to be processed", |hub| {
            hub.counters().removes == 1
        })
        .await;
    fx.hub.seed_entry(&expected_key(), "bin", b"short");
    settle_async("B to be served a delegate again", || async {
        wrapper_b
            .materialize(read_request(ADDRESS), None)
            .await
            .is_ok()
    })
    .await;
    wrapper_b.client.quiesce().await;
    fx.hub.wait_for_open_handles(0).await;
}

/// A response the client cannot decode ends its connection, but the hub has
/// not closed it and may still act on a Remove it holds. The file stays
/// fenced, for every wrapper, until the hub closes that connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removal_outlives_an_undecodable_response_until_the_hub_closes_the_connection() {
    let fx = fixture(|_| {}).await;
    fx.hub.seed_entry(&expected_key(), "bin", b"short");
    let probe_b = crate::testing::Probe::new();
    *probe_b.stat_size.lock().unwrap() = Some(5);
    let wrapper_b = second_wrapper(&fx, probe_b.clone(), |_| {});
    let gate = fx.hub.hold_next_remove(&expected_key());
    let mut losses = fx.wrapper.client.connection_losses();

    // A finds the entry short and sends the Remove. While the hub holds it,
    // the hub sends a frame A's client cannot decode, which ends A's
    // connection on A's side only. The inner layer answers A.
    let read = fx.wrapper.read(read_request(ADDRESS), None);
    let garble = async {
        gate.reached().await;
        gate.send_undecodable_response();
    };
    let (read, ()) = tokio::join!(read, garble);
    assert_eq!(
        collect(read.expect("the inner layer answers")).await,
        CONTENT
    );
    losses.changed().await.unwrap();

    // B would serve the entry, but the hub still holds the Remove.
    for _ in 0..2 {
        let refused = wrapper_b.materialize(read_request(ADDRESS), None).await;
        assert_eq!(
            refused.err().map(|error| error.code()),
            Some(ErrorCode::Unsupported)
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert_eq!(
        fx.hub.counters().removes,
        0,
        "setup: the hub holds the Remove"
    );
    assert!(fx.hub.open_handles() > 0, "setup: the hub holds A's lease");

    // The hub acts on the Remove, then finds A's end closed and closes its
    // own.
    gate.release();
    fx.hub
        .wait_for("the held Remove to be processed", |hub| {
            hub.counters().removes == 1
        })
        .await;
    fx.hub.seed_entry(&expected_key(), "bin", b"short");
    settle_async("B to be served a delegate again", || async {
        wrapper_b
            .materialize(read_request(ADDRESS), None)
            .await
            .is_ok()
    })
    .await;
    wrapper_b.client.quiesce().await;
    fx.hub.wait_for_open_handles(0).await;
}

/// Like [`settle`], for a condition that has to be awaited.
async fn settle_async<F: std::future::Future<Output = bool>>(
    what: &str,
    mut ready: impl FnMut() -> F,
) {
    let deadline = tokio::time::Instant::now() + SETTLE;
    while !ready().await {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}
