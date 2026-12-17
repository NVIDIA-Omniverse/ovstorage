// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `Cache::lookup` hands back a path together with a lease, and promises the
//! path stays readable for the lease's lifetime. The race: a lookup that
//! resolves the target to a CAS key, leases that key, then reads the target
//! row again can be overtaken by a put that repoints the target in between.
//! It would then return the NEW key's path under a lease on the OLD key, so
//! nothing pins the returned file: displacing the target again, or evicting
//! it, unlinks the path the caller is still holding.
//!
//! `lookup` closes this by resolving the target and counting the lease in one
//! IMMEDIATE transaction, then reading the entry it leased instead of
//! resolving the target a second time. Whatever a put does to the target
//! after that transaction commits, the path returned is the one the lease
//! pins: the lookup returns the content the target named when it took effect.
//!
//! The window is driven through `Observer::on_lease(+1)`, which fires after
//! the lease's transaction commits and its connection is released, and before
//! the bytes are read. The observer republishes the target there through a
//! sibling cache over the same roots, on another thread, and waits for it
//! only up to [`WINDOW`]. With the connection released, nothing stops the put,
//! so the republish lands inside the window. Should a change make the put
//! wait for the lookup instead (say, `lookup` taking the target's key flock,
//! which `put` takes), the wait runs out and the republish lands after
//! `lookup` returns. That lookup raced nothing, and every assertion on the
//! final state would pass without the window ever being exercised, so each
//! race test collects the late republish (bounded) and then fails its setup
//! check instead of accepting the pass. Either way the test cannot hang.
//!
//! The sibling stands in for another writer. It has its own connection and,
//! swapped in by [`open_race`], its own `CacheProcess`, so coordination
//! through the main cache's `CacheProcess` does not reach it, as it would not
//! reach another process. It still shares this process's statics: a lookup
//! that coordinated only through those would pass here and still be wrong
//! across processes. The shipped mechanism, SQLite's write lock, is
//! cross-process, so it does not depend on either.

use std::sync::mpsc;
use std::thread::JoinHandle;
use std::time::Duration;

use super::*;

const TARGET: &str = "file://race-775/object";

/// How long `on_lease` holds lookup's lease-to-read window open for the
/// republish. The wait ends as soon as the put lands, and an uncontended put
/// (lookup has released its connection by then) lands in milliseconds, so the
/// bound only matters on a badly loaded machine, where a short one would fail
/// the setup check spuriously. Were the put made to wait for the lookup, this
/// is how long each race test would stall before failing that check.
const WINDOW: Duration = TEST_EVENT_BOUND;

/// Bound on collecting a republish that missed [`WINDOW`]. By then `lookup`
/// has returned, so nothing the put could be waiting on is still held.
const SETTLE: Duration = TEST_EVENT_BOUND;

/// The sibling's republish, started inside `lookup`'s window.
struct Republish {
    thread: JoinHandle<()>,
    done: mpsc::Receiver<Result<ByteCacheEntry>>,
    /// The put's result, when it arrived inside the window.
    landed: Option<Result<ByteCacheEntry>>,
}

impl Republish {
    /// The republished entry, waiting (bounded) if it missed the window.
    fn settle(self) -> ByteCacheEntry {
        let result = match self.landed {
            Some(result) => result,
            None => self
                .done
                .recv_timeout(SETTLE)
                .expect("the sibling republish must finish once lookup returns"),
        };
        self.thread.join().expect("sibling thread");
        result.expect("sibling republish")
    }
}

/// Republishes [`TARGET`] through a sibling cache on the first `on_lease(+1)`
/// after being armed, i.e. inside `lookup` between its lease and its read.
#[derive(Default)]
struct RepublishOnFirstLease {
    armed: Mutex<Option<(Arc<Cache>, &'static [u8])>>,
    republish: Mutex<Option<Republish>>,
}

impl Observer for RepublishOnFirstLease {
    fn on_lease(&self, delta: i32) {
        if delta != 1 {
            return;
        }
        // `take` makes it first-call-only: exactly one republish per armed
        // lookup, and any later lease sees a quiet target, so the tests
        // below reason about a single concurrent writer.
        let armed = self.armed.lock().expect("armed slot").take();
        let Some((sibling, body)) = armed else {
            return;
        };
        let (done_tx, done) = mpsc::channel();
        let thread = std::thread::spawn(move || {
            let _ = done_tx.send(sibling.put(TARGET, body));
        });
        let landed = done.recv_timeout(WINDOW).ok();
        *self.republish.lock().expect("republish slot") = Some(Republish {
            thread,
            done,
            landed,
        });
    }
}

/// A cache wired to [`RepublishOnFirstLease`] plus an uncapped sibling over
/// the same roots. `_temp` is declared last so the roots outlive both caches.
struct Race {
    cache: Cache,
    sibling: Arc<Cache>,
    observer: Arc<RepublishOnFirstLease>,
    _temp: tempfile::TempDir,
}

fn open_race(max_bytes: Option<u64>) -> Race {
    let temp = tempfile::tempdir().unwrap();
    let config = CacheConfig {
        cache_root: temp.path().join("cache"),
    };
    let observer = Arc::new(RepublishOnFirstLease::default());
    let cache = Cache::open_with_options(
        config.clone(),
        CacheOptions {
            max_bytes,
            observer: Some(observer.clone()),
            ..CacheOptions::default()
        },
    )
    .unwrap();
    // Uncapped, so the republish itself never evicts: any eviction in these
    // tests is the one the test asks for.
    let mut sibling = Cache::open(config.clone()).unwrap();
    // The registry hands every open over these roots the main cache's
    // `CacheProcess`, its lease owner. Another process would be an owner of
    // its own, with its own sentinel, under which its leases count, and its
    // own queue of refused releases; so is the sibling.
    sibling.process = lock_owner_sentinel(
        &config.state_dir().join("processes"),
        new_owner_id(sibling.process.pid, &config.state_dir()),
        sibling.process.pid,
        sibling.process_started_unix_ms,
        config.state_dir().join("index.sqlite"),
    )
    .unwrap();
    Race {
        cache,
        sibling: Arc::new(sibling),
        observer,
        _temp: temp,
    }
}

/// Publish `old` under [`TARGET`], then `lookup` it while a sibling
/// republishes `new` from inside the lease-to-read window. Returns once the
/// republish has finished, and fails the setup unless it finished inside the
/// window: one that landed after `lookup` returned raced nothing.
fn lookup_across_republish(race: &Race, old: &'static [u8], new: &'static [u8]) -> ByteCacheLookup {
    race.cache.put(TARGET, old).unwrap();
    *race.observer.armed.lock().unwrap() = Some((Arc::clone(&race.sibling), new));
    let lookup = race.cache.lookup(TARGET);
    // Setup: lookup's lease must start the sibling republish.
    let republish = seam_fired(
        race.observer.republish.lock().unwrap().take(),
        "lease observer",
        "lookup(TARGET)",
        &lookup
            .as_ref()
            .map(|lookup| lookup.as_ref().map(|lookup| &lookup.entry)),
    );
    let lookup = lookup
        .unwrap()
        // A republish after the lookup's transaction committed is not a
        // reason to miss: the lookup already holds a lease on what the target
        // named, and returns that. A lookup that reported a miss whenever the
        // target changed under it would be safe, but fails here by design.
        .expect("lookup across a single republish must still hit");
    let landed_in_window = republish.landed.is_some();
    // Settled before the in-window check, so a failed setup leaves no put
    // running against roots the test is about to remove.
    assert_eq!(
        republish.settle().cas_key,
        sha256_hex(new),
        "setup: the sibling must republish the target"
    );
    assert!(
        landed_in_window,
        "setup: the sibling's republish did not finish within {WINDOW:?} of \
         lookup's lease, so it landed after lookup returned and this lookup raced \
         nothing: either the put waits on something lookup holds across its \
         lease-to-read window, and the test needs another way into it, or WINDOW \
         is too short for this runner"
    );
    lookup
}

fn lease_key(lookup: &ByteCacheLookup) -> &str {
    &lookup
        .lease
        .as_ref()
        .expect("a lookup hit must carry a lease")
        .cas_key
}

/// Every CAS key the shared index counts a live lease on, with its count.
fn live_leases(cache: &Cache) -> Vec<(String, i64)> {
    let conn = cache.conn().unwrap();
    let mut statement = conn
        .prepare(
            "SELECT cas_key, lease_count FROM cache_entries \
             WHERE lease_count > 0 ORDER BY cas_key",
        )
        .unwrap();
    statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .collect::<rusqlite::Result<_>>()
        .unwrap()
}

#[test]
fn lookup_without_a_concurrent_put_pins_the_path_it_returns() {
    // Control: with no republish in the window the lease and the returned
    // path name the same key, so the pressure the race tests apply below is
    // survivable and their failures are the race, not the pressure.
    let race = open_race(Some(4));
    race.cache.put(TARGET, b"old").unwrap();
    let lookup = race.cache.lookup(TARGET).unwrap().expect("hit");
    assert_eq!(lookup.entry.cas_key, lease_key(&lookup));
    assert_eq!(
        sha256_hex(&fs::read(&lookup.entry.path).unwrap()),
        lease_key(&lookup)
    );

    // Displace the target (the displaced blob is leased, so it stays), then
    // push the cache over its 4-byte budget and collect.
    race.cache.put(TARGET, b"over the budget").unwrap();
    race.cache.gc().unwrap();
    assert_eq!(
        fs::read(&lookup.entry.path).ok().as_deref(),
        Some(&b"old"[..]),
        "a leased lookup path must survive displacement and eviction"
    );
}

#[test]
fn lookup_never_returns_a_path_for_a_key_its_lease_does_not_pin() {
    // lookup leases the key it resolved (`old`) and the sibling then
    // repoints the target to `new`. A lookup that read the target row again
    // would return `new`'s entry beside the lease on `old`. Because `lookup`
    // reads the entry it leased, the returned key, the blob at its path and
    // the lease all name `old`.
    let race = open_race(None);
    let lookup = lookup_across_republish(&race, b"old", b"new");
    assert_eq!(
        lookup.entry.cas_key,
        lease_key(&lookup),
        "#775: lookup returned the path of one CAS key under a lease on another; \
         the returned blob is unpinned"
    );
    assert_eq!(
        sha256_hex(&fs::read(&lookup.entry.path).unwrap()),
        lease_key(&lookup),
        "#775: lookup's path must hold the content its lease pins"
    );

    // The index must count exactly the lease the lookup returns. A lookup
    // that leased one key and then another (say, retrying after spotting the
    // mismatch) and did not release the first would leave a stray
    // `lease_count` that pins its blob against eviction and reclamation until
    // a recovery finds no live sibling, so every raced lookup would add
    // unbudgeted bytes.
    assert_eq!(
        live_leases(&race.cache),
        vec![(lease_key(&lookup).to_owned(), 1)],
        "#775: lookup must leave exactly the lease it returns counted; a stray \
         lease_count on another blob was never released"
    );
    // The lease is what keeps `old` alive past the sibling's displacement;
    // dropping it must release the count and let reclamation take the blob.
    drop(lookup);
    assert!(
        live_leases(&race.cache).is_empty(),
        "dropping the lookup must release its lease"
    );
    assert!(
        !cas_path(&race.cache.store_dir, &sha256_hex(b"old"))
            .unwrap()
            .exists(),
        "the displaced blob must be reclaimed once no lease pins it"
    );
}

#[test]
fn lookup_path_survives_displacement_while_its_lease_lives() {
    // The consequence the race would have: had lookup returned `new` under
    // a lease on `old`, the next put to the target would reclaim `new` as the
    // displaced blob and unlink the path the caller is still holding a lease
    // for. Here the returned path is `old`'s, already displaced once by the
    // sibling and held by the lease; displacing the target again reclaims
    // `new`, which nobody holds, and must leave the returned path readable.
    let race = open_race(None);
    let lookup = lookup_across_republish(&race, b"old", b"new");
    race.cache.put(TARGET, b"newest").unwrap();
    assert_eq!(
        fs::read(&lookup.entry.path).ok().as_deref(),
        Some(&b"old"[..]),
        "#775: displacing the target unlinked the path lookup returned while its \
         lease was still live"
    );
}

#[test]
fn lookup_path_survives_eviction_while_its_lease_lives() {
    // The same race, reached by size pressure instead of displacement: the
    // republished body alone exceeds the 4-byte budget, so `gc` must evict.
    // Had lookup returned `new` under a lease on `old`, `gc` would evict the
    // target's row and unlink the returned path. Here the returned path is
    // `old`'s, and its lease is what must hold it back while `gc` brings the
    // cache under budget.
    let race = open_race(Some(4));
    let lookup = lookup_across_republish(&race, b"old", b"new, over the budget");
    assert!(
        race.cache.status().unwrap().total_bytes > 4,
        "setup: the republished row must put the cache over budget"
    );
    race.cache.gc().unwrap();
    assert_eq!(
        fs::read(&lookup.entry.path).ok().as_deref(),
        Some(&b"old"[..]),
        "#775: eviction unlinked the path lookup returned while its lease was \
         still live"
    );
}
