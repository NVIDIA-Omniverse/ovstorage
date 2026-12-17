// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The Router's hold on an operation whose only route is an anonymous scheme
//! fallback while a connection in the graph is settling.
//!
//! A connection publishes its roots only once it is added and authenticated.
//! Until then an address it is about to serve matches no prefix, and the route
//! table's second tier hands it to whichever child published the anonymous
//! fallback root for its scheme. That answer is wrong in a way the caller
//! cannot see: a private container read anonymously answers with whatever the
//! origin says to an anonymous caller (Azure's 409, S3's 403), not with
//! anything about sign-in.
//!
//! So an operation whose only route is an anonymous fallback waits while any
//! connection is **settling**, and routes again each time that changes:
//!
//! - an add or replacement is in flight through this Router;
//! - a connection is parked awaiting authentication with no roots published
//!   ([`awaiting_roots`]);
//! - a credential update forwarded through this Router is in flight on a
//!   connection that lists no addresses; or
//! - a connection has resumed and lists an address the route table has no
//!   prefix root for yet, while the catch-up that publishes it is attempted.
//!
//! A connection settles when the add fails or returns, when its credential
//! update returns, when it resumes and its roots are published, when it is
//! removed, or when it ends in any state other than parked. The operation then
//! routes again, from the table in force when it found nothing settling: to
//! the connection when it published a root that matches, and to the fallback
//! otherwise. The hold is bounded only by the operation's own cancellation
//! token.
//!
//! What is never held: an address a prefix root serves, an address whose
//! fallback carries a sign-in ([`SCHEME_FALLBACK_SIGNED_IN`]), and an address
//! nothing routes, which keeps the `NoRoute` diagnostic it always had.
//! `root_info_for` is held exactly like dispatch, so its answer is current: a
//! layer that decides from the route's description (the auth layer's case
//! rule, the alias layer's precedence probe) decides from the same settled
//! table the operation is routed by. `root_info_for_cached` is never held: it
//! answers from the table as published, which may not be current, and may
//! decline. A lookup that must not wait uses it first, falling back to the
//! held lookup only when it declines: connection management, such as an alias
//! delegating a sign-in or a host signing in by address, looks up the
//! connection the sign-in is for, and the hold may be waiting for exactly
//! that sign-in.
//!
//! **Why a parked connection is the whole signal.** A connection reports
//! `Authenticated` only once it serves its roots: a connection set shows the
//! state it had before sign-in, in its listings and on its stream alike,
//! until its session hook has installed the roots it discovered. So a
//! connection authenticated with no addresses has nothing left to publish,
//! and nothing the hold could wait for. The one way out of parked that runs
//! no session hook is a credential update that leaves the connection
//! anonymous, whose layer discovers its roots before the update returns; the
//! Router forwards that update, so it holds while it is in flight.
//!
//! **Why "anonymous fallback" is read from the root's marker.** The table's
//! second tier is the only place an address reaches a layer without a
//! connection choosing it, and the layer that grants it says so on the root it
//! publishes, as [`SCHEME_FALLBACK_METADATA_KEY`]. That marker crosses the
//! plugin ABI and the broker unchanged, so the decision needs no layer names,
//! kinds or schemes.
//!
//! # Invariant
//!
//! **A held operation always converges to the children's current truth, and
//! an operation that cannot need holding is never slowed by it.** Five rules
//! uphold it:
//!
//! 1. **The fast path trusts the Router's own records only when they cannot
//!    hide a hold.** With no add in flight, no catch-up being attempted, every
//!    recorded connection at rest (authenticated or anonymous, listing
//!    addresses), and a listing that every child answered completed since
//!    the last event the Router observed, the fallback answers at once: no
//!    listing and no wait. Every event the Router observes bumps the
//!    generation (rule 3) and so makes the records stale: a table publish,
//!    an add or removal ending however it ends, a catch-up ending, a
//!    forwarded sign-in's outcome, a frame on a connection watch the Router
//!    serves. A connection that drops its roots changes the table; one with
//!    no roots to drop (refused or parked) is never at
//!    rest. A reader takes the table generation's guard before the records,
//!    and a publish holds it from the table swap to its bump, so no reader
//!    pairs a new table with older freshness. A connection a child creates
//!    and parks on its own while nothing is held, announcing no roots and
//!    listed by no one through the Router, reaches it through no signal at
//!    all, and the read is answered by the fallback as it would be without
//!    the hold.
//! 2. **Otherwise the decision reads the children afresh.** It waits for one
//!    listing of every child that started after it arrived, fixed when it
//!    asks and moved by nothing after, shared by every decision waiting at
//!    the time and run outside any lock a decision holds. Each pass ends
//!    within its children's bounds, so the wait does too.
//!    The listing is an in-memory read on every in-tree layer and its update
//!    streams are dropped unpolled, so it starts no bridge thread. A child
//!    whose listing fails or times out keeps the rows it had: one last seen
//!    settling still holds, and one never seen holds nothing; such a listing
//!    leaves the records stale. A listing never overwrites a row recorded
//!    after it began: a removal recorded while one is in flight leaves a
//!    tombstone until no listing is. An identical listing changes nothing.
//!    Listings a host asks the Router for answer under the caller's context,
//!    which a child may filter, so they add and update rows but remove none
//!    and never make the records fresh; one that fails makes them stale and
//!    advances the generation, so no listing that ran alongside it can make
//!    them fresh again.
//! 3. **Every change bumps one generation**, the version of
//!    [`Settling::changed`]: a published route table, an add, replacement or
//!    credential update starting or ending, each change to the records, each
//!    frame or retry of the connection watch, a forwarded operation that ends
//!    without a connection to record, and each catch-up ending. A decision subscribes
//!    to it before it reads anything and re-checks it before dispatching to
//!    the fallback.
//! 4. **Every wait in a decision wakes by its backstop deadline.** The
//!    deadline backs off from 50 ms to 5 s and is the decision's own: a
//!    change wake does not move it. At each tick the decision reads the
//!    listing count from the records rather than from its wake-up, and a
//!    held decision re-evaluates, so a lost wake-up costs at most one
//!    interval, and progress never depends on one event arriving, on events
//!    pausing, or on change detection being right. A tick never moves the
//!    listing a decision waits for (rule 2). While anything is held, the
//!    children's connection streams are watched too, and the watch
//!    re-subscribes with the same backoff. The Router's background tasks
//!    (catch-ups, re-reads, probes) wait only on calls bounded by their own
//!    deadline and on their retry sleeps.
//! 5. **Nothing a held decision waits for depends on a later event alone.** A
//!    connection first seen, or seen resuming (listing addresses after it
//!    listed none), with an address no prefix root serves gets a catch-up,
//!    retried with backoff (re-reading its child before each retry) until one
//!    publishes or the connection lists no unpublished address. A parked
//!    connection holds until it resumes, is refused, or is removed, each of
//!    which its child reports, and a credential update holds until it
//!    returns, however it ends.
//!
//! Nothing is subscribed while nothing is held, so a Router with no held
//! operation runs no connection bridge thread, and its children are listed
//! only by decisions that may need holding.

use std::time::Duration;

use parking_lot::Mutex;
use tokio::sync::watch;

use super::*;

/// The first and the longest delay between attempts to recover an
/// observation: 50 ms doubling to 5 s, as the root watchers back off.
const RETRY_BASE: Duration = Duration::from_millis(50);
const RETRY_MAX: Duration = Duration::from_secs(5);

#[cfg(test)]
thread_local! {
    /// Drops the next listing count published on this thread, as a lost
    /// wake-up would. A paused-clock test runs its runtime on one thread.
    static LOSE_NEXT_LISTING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Runs once, just before a held decision on this thread checks whether
    /// anything still settles.
    #[allow(clippy::type_complexity)]
    static BEFORE_SETTLED_CHECK: std::cell::Cell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::Cell::new(None) };
}

fn retry_delay(attempt: u32) -> Duration {
    RETRY_MAX.min(RETRY_BASE.saturating_mul(1u32 << attempt.min(10)))
}

/// Whether `connection` is parked awaiting authentication with no roots
/// published: the state in which it may later publish a root that serves an
/// address the anonymous fallback would otherwise answer.
///
/// `AuthFailed` is not parked: the credential was refused, and the connection
/// answers nothing until a host supplies another one. An `AwaitingAuth`
/// connection that already publishes roots is not parked either; the
/// addresses it serves route to it.
fn awaiting_roots(connection: &Connection) -> bool {
    connection.current_addresses.is_empty()
        && matches!(
            connection.auth_state,
            ConnectionAuthState::AwaitingAuth { .. }
        )
}

/// Whether `connection` is at rest: it serves its addresses and can only stop
/// doing so by changing the route table (rule 1).
fn at_rest(connection: &Connection) -> bool {
    !connection.current_addresses.is_empty()
        && matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous
        )
}

/// What this Router knows about the connections that have not settled. See
/// the module docs.
pub(super) struct Settling {
    state: Mutex<SettlingState>,
    /// Bumped on every change that can alter a held decision. Carries no
    /// value: a receiver re-reads the route table and [`SettlingState`].
    changed: watch::Sender<()>,
    /// Counts [`Settling::notify`] calls: the records are fresh only while
    /// it still reads what it read when a complete listing began.
    epoch: AtomicU64,
    /// The number of the last listing of the children that has ended.
    listed: watch::Sender<u64>,
    /// The runtime the Router was built on. Watchers, listings and catch-ups
    /// are spawned here, including from a forwarded auth stream a host pulls
    /// on a thread of its own.
    runtime: tokio::runtime::Handle,
    /// The Router's token: dropping the Router stops every watcher, listing
    /// and catch-up retry.
    cancel: CancellationToken,
}

#[derive(Default)]
struct SettlingState {
    /// Adds and replacements in flight through this Router.
    adds: usize,
    /// Credential updates in flight through this Router, one entry per
    /// update, by the connection each names.
    updates: Vec<Key>,
    /// Every connection the listings and forwarded operations have reported,
    /// as last observed, and a tombstone for each forwarded removal that no
    /// listing has confirmed yet.
    rows: Vec<Row>,
    /// Connections whose catch-up is still being attempted, each with a
    /// revision that counts the resumes seen while it runs.
    publishing: Vec<(Key, u64)>,
    /// Stamps each recorded row, so a snapshot can tell which rows were
    /// recorded after its listing began.
    seq: u64,
    /// The number of the last listing started, whether one is running, and
    /// whether another is wanted once it ends.
    listings: u64,
    listing: bool,
    relist: bool,
    /// The [`Settling::epoch`] the last complete listing began at. The
    /// records are fresh while the epoch still reads it.
    fresh_at: Option<u64>,
    /// Listings of any kind in flight. A removal recorded while none is
    /// leaves no tombstone, and the last to end clears the tombstones.
    reading: usize,
    /// Children whose last listing did not answer within its bound, and
    /// those being listed on a task of their own because of it.
    unresponsive: Vec<LayerHandle>,
    probing: Vec<LayerHandle>,
    /// Operations held right now, and the token of the connection watcher
    /// that runs while there are any.
    holders: usize,
    watcher: Option<CancellationToken>,
}

/// A connection, by the child that reported it.
#[derive(Clone)]
struct Key {
    child: LayerHandle,
    /// The target the row names, when it names one.
    target: Option<String>,
    id: ConnectionId,
}

impl Key {
    fn of(child: &LayerHandle, connection: &Connection) -> Self {
        Self {
            child: child.clone(),
            target: connection.owning_target.clone(),
            id: connection.id.clone(),
        }
    }

    /// The same connection: an id is unique only within its target, so the
    /// targets must agree too, as the Router's connection watch compares
    /// them.
    fn names(&self, other: &Key) -> bool {
        Arc::ptr_eq(&self.child, &other.child) && self.id == other.id && self.target == other.target
    }
}

struct Row {
    key: Key,
    addresses: Vec<Url>,
    /// [`awaiting_roots`], as of this observation.
    settling: bool,
    /// [`at_rest`], as of this observation. A tombstone is at rest.
    at_rest: bool,
    /// A removal recorded while a listing was in flight.
    tombstone: bool,
    /// [`SettlingState::seq`] when the row was recorded.
    seq: u64,
}

impl Row {
    fn new(key: Key, connection: &Connection, seq: u64) -> Self {
        Self {
            key,
            addresses: connection.current_addresses.clone(),
            settling: awaiting_roots(connection),
            at_rest: at_rest(connection),
            tombstone: false,
            seq,
        }
    }

    /// A removal the Router forwarded, recorded at `seq` so no listing that
    /// began before it can bring the connection back.
    fn tombstone(key: Key, seq: u64) -> Self {
        Self {
            key,
            addresses: Vec::new(),
            settling: false,
            at_rest: true,
            tombstone: true,
            seq,
        }
    }

    fn same_state(&self, other: &Row) -> bool {
        self.addresses == other.addresses
            && self.settling == other.settling
            && self.at_rest == other.at_rest
    }
}

/// Whether a connection observed as `row`, previously `earlier` (`None` when
/// first seen), needs a catch-up to publish its addresses: it lists some and
/// is not settling, and before it was settling, listed none, or had not been
/// seen. A connection that lists addresses for the first time has resumed,
/// whether from parked or from a credential update that discovered them.
fn needs_publishing(row: &Row, earlier: Option<&Row>) -> bool {
    !row.settling
        && !row.addresses.is_empty()
        && earlier.is_none_or(|row| row.settling || row.addresses.is_empty())
}

impl SettlingState {
    /// Record an event about `connection` from `child`: a forwarded
    /// operation's answer or a frame on the child's stream. Returns its key
    /// when a catch-up must be started for it ([`needs_publishing`]).
    fn record(&mut self, child: &LayerHandle, connection: &Connection) -> Option<Key> {
        let key = Key::of(child, connection);
        let index = self.rows.iter().position(|row| row.key.names(&key));
        let earlier = index.map(|index| &self.rows[index]);
        self.seq += 1;
        let row = Row::new(key.clone(), connection, self.seq);
        let publish = needs_publishing(&row, earlier);
        match index {
            Some(index) => self.rows[index] = row,
            None => self.rows.push(row),
        }
        (publish && self.reserve(&key)).then_some(key)
    }

    /// Count a connection as publishing, under the same guard that recorded
    /// it, so no reader sees it neither settling nor publishing. `true` when
    /// no catch-up runs for it yet.
    fn reserve(&mut self, key: &Key) -> bool {
        match self.publishing.iter_mut().find(|(held, _)| held.names(key)) {
            Some((_, revision)) => {
                *revision += 1;
                false
            }
            None => {
                self.publishing.push((key.clone(), 0));
                true
            }
        }
    }

    fn publishing_revision(&self, key: &Key) -> Option<u64> {
        self.publishing
            .iter()
            .find(|(held, _)| held.names(key))
            .map(|(_, revision)| *revision)
    }

    /// Replace what is known about `child` with `connections`, a snapshot
    /// taken by a listing that began at `since`.
    /// A snapshot that may be partial (`!complete`), as one filtered for a
    /// host's caller may be, adds and updates rows but removes none.
    ///
    /// A row recorded after `since`, a tombstone included, stands over the
    /// snapshot, which may have been read before it. Rows are matched one to
    /// one, so an identical snapshot reports no change even when a child
    /// lists two connections under one key.
    fn replace(
        &mut self,
        child: &LayerHandle,
        connections: &[Connection],
        since: u64,
        complete: bool,
    ) -> (Vec<Key>, bool) {
        let (previous, kept): (Vec<Row>, Vec<Row>) = std::mem::take(&mut self.rows)
            .into_iter()
            .partition(|row| Arc::ptr_eq(&row.key.child, child));
        self.rows = kept;
        let (newer, previous): (Vec<Row>, Vec<Row>) =
            previous.into_iter().partition(|row| row.seq > since);
        let mut previous: Vec<Option<Row>> = previous.into_iter().map(Some).collect();
        let mut publish = Vec::new();
        let mut changed = false;
        for connection in connections {
            let key = Key::of(child, connection);
            if newer.iter().any(|row| row.key.names(&key)) {
                continue;
            }
            let earlier = previous
                .iter_mut()
                .find(|row| row.as_ref().is_some_and(|row| row.key.names(&key)))
                .and_then(Option::take);
            let mut row = Row::new(key.clone(), connection, 0);
            match earlier.as_ref().filter(|earlier| earlier.same_state(&row)) {
                Some(earlier) => {
                    row.seq = earlier.seq;
                }
                None => {
                    changed = true;
                    self.seq += 1;
                    row.seq = self.seq;
                }
            }
            if needs_publishing(&row, earlier.as_ref()) && self.reserve(&key) {
                publish.push(key);
            }
            self.rows.push(row);
        }
        if complete {
            changed |= previous.iter().any(Option::is_some);
        } else {
            self.rows.extend(previous.into_iter().flatten());
        }
        self.rows.extend(newer);
        (publish, changed)
    }

    /// The addresses of every connection whose catch-up is still being
    /// attempted, as it currently lists them.
    fn unpublished(&self) -> Vec<Url> {
        self.publishing
            .iter()
            .filter_map(|(key, _)| self.resumed_row(key))
            .flat_map(|row| row.addresses.iter().cloned())
            .collect()
    }

    fn resumed_row(&self, key: &Key) -> Option<&Row> {
        self.rows
            .iter()
            .find(|row| row.key.names(key) && !row.settling && !row.addresses.is_empty())
    }

    /// Whether `row` lists no addresses while a credential update to its
    /// connection is in flight: the update may publish its roots only as it
    /// returns. A row that does not name its target matches an update to
    /// any target of the same child with the same id.
    fn updating(&self, row: &Row) -> bool {
        !row.tombstone
            && row.addresses.is_empty()
            && self.updates.iter().any(|update| {
                Arc::ptr_eq(&update.child, &row.key.child)
                    && update.id == row.key.id
                    && row
                        .key
                        .target
                        .as_ref()
                        .is_none_or(|target| update.target.as_ref() == Some(target))
            })
    }
}

/// A listing in flight, of any kind. The last to end clears the tombstones:
/// no listing that began before their removals can still land.
struct Reading<'a>(&'a Settling);

impl<'a> Reading<'a> {
    fn begin(settling: &'a Settling) -> Self {
        settling.state.lock().reading += 1;
        Self(settling)
    }
}

impl Drop for Reading<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.reading -= 1;
        if state.reading == 0 {
            state.rows.retain(|row| !row.tombstone);
        }
    }
}

/// A listing the Router answers for a caller, fed into the records. The
/// caller's context may filter what a child reports, so it only adds to the
/// records and never makes them fresh; one that does not complete makes
/// them stale.
pub(super) struct RouterListing<'a> {
    settling: &'a Settling,
    _reading: Reading<'a>,
    /// Where the records stood when the listing began.
    pub(super) since: u64,
    completed: bool,
}

impl Drop for RouterListing<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.settling.state.lock().fresh_at = None;
            // A complete listing running alongside stamps the epoch it began
            // at; moving the epoch keeps that stamp from making the records
            // fresh again.
            self.settling.notify();
        }
    }
}

/// One held operation. While any exist, the children's connection update
/// streams are watched; dropping the last one stops the watcher.
pub(super) struct Holding<'a>(&'a Settling);

impl Drop for Holding<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock();
        state.holders -= 1;
        if state.holders == 0
            && let Some(watcher) = state.watcher.take()
        {
            watcher.cancel();
        }
    }
}

/// An add or replacement in flight. Dropping it ends the add however the add
/// ends, including a caller future dropped mid-add.
pub(super) struct AddInFlight<'a>(&'a Settling);

impl Drop for AddInFlight<'_> {
    fn drop(&mut self) {
        self.0.state.lock().adds -= 1;
        self.0.notify();
    }
}

/// A credential update in flight. Dropping it ends the update however it
/// ends, including a caller future dropped mid-update.
pub(super) struct UpdateInFlight<'a> {
    settling: &'a Settling,
    key: Key,
}

impl Drop for UpdateInFlight<'_> {
    fn drop(&mut self) {
        {
            let mut state = self.settling.state.lock();
            if let Some(index) = state
                .updates
                .iter()
                .position(|update| update.names(&self.key))
            {
                state.updates.swap_remove(index);
            }
        }
        self.settling.notify();
    }
}

impl Settling {
    pub(super) fn new(cancel: CancellationToken) -> Self {
        Self {
            state: Mutex::new(SettlingState::default()),
            changed: watch::Sender::new(()),
            epoch: AtomicU64::new(0),
            listed: watch::Sender::new(0),
            runtime: tokio::runtime::Handle::current(),
            cancel,
        }
    }

    /// Publish the number of the last listing to end. Called under the
    /// state guard that advanced it, and never moves the value back, so no
    /// waiter sees an older count after a newer one.
    fn publish_listings(&self, listings: u64) {
        #[cfg(test)]
        if LOSE_NEXT_LISTING.with(|lose| lose.replace(false)) {
            return;
        }
        self.listed.send_if_modified(|published| {
            let newer = listings > *published;
            if newer {
                *published = listings;
            }
            newer
        });
    }

    /// Wake every held operation so it routes again.
    pub(super) fn notify(&self) {
        self.epoch.fetch_add(1, AtomicOrdering::SeqCst);
        self.changed.send_replace(());
    }

    pub(super) fn begin_add(&self) -> AddInFlight<'_> {
        self.state.lock().adds += 1;
        self.notify();
        AddInFlight(self)
    }

    /// A credential update to the connection at `(child, target, id)` is
    /// forwarded; until it ends, the connection settles if it lists no
    /// addresses ([`SettlingState::updating`]).
    pub(super) fn begin_update(
        &self,
        child: &LayerHandle,
        target: &str,
        id: &ConnectionId,
    ) -> UpdateInFlight<'_> {
        let key = Key {
            child: child.clone(),
            target: Some(target.to_string()),
            id: id.clone(),
        };
        self.state.lock().updates.push(key.clone());
        self.notify();
        UpdateInFlight {
            settling: self,
            key,
        }
    }

    /// The connection at `(child, target, id)` is gone, so it settles. Its
    /// row becomes a tombstone that a listing begun before the removal cannot
    /// overwrite.
    pub(super) fn forget(&self, child: &LayerHandle, target: &str, id: &ConnectionId) {
        let key = Key {
            child: child.clone(),
            target: Some(target.to_string()),
            id: id.clone(),
        };
        {
            let mut state = self.state.lock();
            // Only a row known to be under `target`: an unattributed row with
            // the same id may belong to a sibling target of the same child,
            // and the child's own listing says whether it went too.
            state.rows.retain(|row| !row.key.names(&key));
            state.seq += 1;
            let seq = state.seq;
            if state.reading > 0 {
                state.rows.push(Row::tombstone(key, seq));
            }
        }
        self.notify();
    }
}

impl RouterState {
    /// Whether any connection is settling. See the module docs.
    fn connection_settling(&self) -> bool {
        let unpublished = {
            let state = self.settling.state.lock();
            if state.adds > 0
                || state
                    .rows
                    .iter()
                    .any(|row| row.settling || state.updating(row))
            {
                return true;
            }
            state.unpublished()
        };
        let routes = self.routes.read();
        unpublished
            .iter()
            .any(|address| routes.lookup_prefix(address).is_none())
    }

    /// The route for `url` once nothing is settling, read from the table in
    /// force at that moment, or `None` while something still settles.
    ///
    /// Read under the table generation's guard, as [`Self::records_at_rest`]
    /// is: `rebuild` holds it from the table swap to its notify, so the
    /// verdict and the route come from one table, and a root a catch-up has
    /// just published serves the operation it ends the hold for.
    fn settled_route(&self, url: &Url) -> Option<Option<LayerHandle>> {
        let _applied = self.applied_generation.lock();
        if self.connection_settling() {
            return None;
        }
        Some(
            self.routes
                .read()
                .lookup(url)
                .map(|(_, child)| child.clone()),
        )
    }

    /// Whether the records alone show that nothing can need holding (rule
    /// 1): no add in flight, no catch-up being attempted, every row at rest,
    /// and a complete listing begun since the last event observed.
    fn records_at_rest(&self) -> bool {
        // Taken before the records, as `rebuild` holds it from the table swap
        // to its notify: a reader that saw a newly published table waits here
        // until the epoch has moved with it.
        let _applied = self.applied_generation.lock();
        let state = self.settling.state.lock();
        state.adds == 0
            && state.publishing.is_empty()
            && state.fresh_at == Some(self.settling.epoch.load(AtomicOrdering::SeqCst))
            && state.rows.iter().all(|row| row.at_rest)
    }

    /// Start a listing the Router answers for a caller: what its children
    /// report goes into the records too (rule 2).
    pub(super) fn begin_router_listing(&self) -> RouterListing<'_> {
        RouterListing {
            settling: &self.settling,
            _reading: Reading::begin(&self.settling),
            since: self.observation_seq(),
            completed: false,
        }
    }

    /// Every child answered the caller's listing.
    pub(super) fn end_router_listing(&self, mut listing: RouterListing<'_>) {
        listing.completed = true;
    }

    /// Record what `child` reported to a caller's listing begun at `since`:
    /// rows to add or update, never a complete view (see [`RouterListing`]).
    pub(super) fn observe_caller_snapshot(
        self: &Arc<Self>,
        child: &LayerHandle,
        connections: Vec<Connection>,
        since: u64,
    ) {
        self.observe_snapshot(child, connections, since, false);
    }

    /// Record what a connection operation this Router forwarded says about
    /// the connection.
    pub(super) fn observe_connection(
        self: &Arc<Self>,
        child: &LayerHandle,
        connection: &Connection,
    ) {
        let publish = self.settling.state.lock().record(child, connection);
        self.settled(publish);
    }

    /// Record `child`'s snapshot of its connections, taken by a listing that
    /// began at `since` ([`RouterState::observation_seq`]), complete unless
    /// `complete` says otherwise. Wakes
    /// held operations only when it changed what is known.
    fn observe_snapshot(
        self: &Arc<Self>,
        child: &LayerHandle,
        mut connections: Vec<Connection>,
        since: u64,
        complete: bool,
    ) {
        let sole_target = ovstorage_layer::sole_owning_target(&child.owned_targets());
        for connection in &mut connections {
            attribute_row_in(self, child, &sole_target, connection);
        }
        let (publish, changed) =
            self.settling
                .state
                .lock()
                .replace(child, &connections, since, complete);
        for key in publish {
            self.publish_resumed(key);
        }
        if changed {
            self.settling.notify();
        }
    }

    /// Start a catch-up for each connection in `publish`, then wake every
    /// held operation.
    fn settled(self: &Arc<Self>, publish: impl IntoIterator<Item = Key>) {
        for key in publish {
            self.publish_resumed(key);
        }
        self.settling.notify();
    }

    /// Publish a connection's roots, when one of its addresses has no prefix
    /// route yet. The connection counts as settling while that is so and a
    /// catch-up is being attempted; see [`SettlingState::unpublished`].
    ///
    /// The catch-up is the ordinary post-commit one, bounded by its own
    /// deadline. One that fails is retried with backoff, re-reading the
    /// connection's child before each retry, until one publishes, the
    /// connection's addresses all route, or it lists none of them (removed,
    /// or parked again). A catch-up that publishes a table that does not
    /// route an address ends the hold, and the operation held for it routes
    /// to the fallback. The reservation is released only under the same
    /// guard that confirms no resume arrived since the decision to stop.
    ///
    /// Under nested Routers, this catch-up reads an inner Router's published
    /// table; the inner Router holds its own operations by the same rule, and
    /// its publish reaches this one through its root stream.
    fn publish_resumed(self: &Arc<Self>, key: Key) {
        let state = Arc::downgrade(self);
        let cancel = self.settling.cancel.clone();
        self.settling.runtime.spawn(async move {
            let mut attempt = 0u32;
            loop {
                // Held only to start the catch-up, like every other task that
                // runs for the Router.
                let (task, revision) = {
                    let Some(strong) = state.upgrade() else {
                        return;
                    };
                    let revision = strong.settling.state.lock().publishing_revision(&key);
                    if !strong.still_unpublished(&key) {
                        if strong.finish_publishing(&key, revision) {
                            return;
                        }
                        continue;
                    }
                    let task =
                        spawn_catch_up(&strong, strong.next_generation(), cancel.child_token());
                    (task, revision)
                };
                let published = tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    result = task => matches!(result, Ok(Ok(()))),
                };
                if published {
                    let Some(strong) = state.upgrade() else {
                        return;
                    };
                    // A resume seen while this catch-up ran may list other
                    // addresses, so it is checked again.
                    if strong.finish_publishing(&key, revision) {
                        return;
                    }
                    attempt = 0;
                    continue;
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(retry_delay(attempt)) => {}
                }
                attempt = attempt.saturating_add(1);
                // Re-read the child, so a connection removed or parked while
                // nothing watches its stream ends the retry.
                let Some(strong) = state.upgrade() else {
                    return;
                };
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = strong.relist_child(&key.child) => {}
                }
            }
        });
    }

    /// Release `key`'s reservation if no resume was recorded since
    /// `revision` was read, and wake held operations. `false` when one was:
    /// the catch-up loop goes on for it.
    fn finish_publishing(&self, key: &Key, revision: Option<u64>) -> bool {
        {
            let mut state = self.settling.state.lock();
            if state.publishing_revision(key) != revision {
                return false;
            }
            state.publishing.retain(|(held, _)| !held.names(key));
        }
        self.settling.notify();
        true
    }

    fn still_unpublished(&self, key: &Key) -> bool {
        let addresses = match self.settling.state.lock().resumed_row(key) {
            Some(row) => row.addresses.clone(),
            None => return false,
        };
        let routes = self.routes.read();
        addresses
            .iter()
            .any(|address| routes.lookup_prefix(address).is_none())
    }

    /// Where the record stands: a listing taken at this point reports
    /// nothing newer than this.
    pub(super) fn observation_seq(&self) -> u64 {
        self.settling.state.lock().seq
    }

    /// Read one child's connections into the records.
    async fn relist_child(self: &Arc<Self>, child: &LayerHandle) {
        let _reading = Reading::begin(&self.settling);
        let since = self.observation_seq();
        let cx = Extensions::new();
        let listing = bounded_child_call(&self.settling.cancel, |token| {
            child.list_connections(&cx, Some(token))
        })
        .await;
        // The update stream is dropped unpolled.
        if let Ok(Ok((snapshot, _updates))) = listing {
            self.observe_snapshot(child, snapshot.connections, since, true);
        }
    }

    /// Ask for a listing of every child that starts after this call, and
    /// return the count of listings that will have ended once it has: the
    /// running one may have read a child already, so it is the one after
    /// that. Concurrent callers share it, and it runs on a task of its own,
    /// so no caller holds anything while a child answers.
    fn request_listing(self: &Arc<Self>) -> u64 {
        let mut state = self.settling.state.lock();
        if state.listing {
            state.relist = true;
            state.listings + 2
        } else {
            state.listing = true;
            self.spawn_listing();
            state.listings + 1
        }
    }

    /// Whether the listing `wanted` names has ended, read from the records
    /// rather than from [`Settling::listed`], so a lost wake-up costs no
    /// more than the wait that missed it. Asks again only if no worker runs
    /// to end it.
    fn listed_through(self: &Arc<Self>, wanted: u64) -> bool {
        let (listed, running) = {
            let state = self.settling.state.lock();
            (state.listings >= wanted, state.listing)
        };
        if !listed && !running {
            self.request_listing();
        }
        listed
    }

    /// List every child, and again for as long as a caller asked for another
    /// while one ran.
    ///
    /// Each pass ends under the same guard that decides whether another is
    /// wanted, and the worker stops under it too, so a caller either finds
    /// the worker running and is served by its next pass, or finds none and
    /// starts one: no request falls between the two.
    fn spawn_listing(self: &Arc<Self>) {
        let state = Arc::downgrade(self);
        let cancel = self.settling.cancel.clone();
        self.settling.runtime.spawn(async move {
            /// Ends the listing if this task ends any other way, counting the
            /// pass that was running and the one asked for after it, so no
            /// caller waits on a listing that will never run.
            struct Ending(Option<Weak<RouterState>>);
            impl Drop for Ending {
                fn drop(&mut self) {
                    if let Some(state) = self.0.take().and_then(|state| state.upgrade()) {
                        let mut settling = state.settling.state.lock();
                        settling.listing = false;
                        settling.listings += 1 + u64::from(std::mem::take(&mut settling.relist));
                        state.settling.publish_listings(settling.listings);
                    }
                }
            }
            let mut ending = Ending(Some(state.clone()));
            loop {
                let Some(strong) = state.upgrade() else {
                    return;
                };
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = strong.list_children_once() => {}
                }
                let mut settling = strong.settling.state.lock();
                settling.listings += 1;
                let again = std::mem::take(&mut settling.relist);
                if !again {
                    settling.listing = false;
                }
                strong.settling.publish_listings(settling.listings);
                drop(settling);
                if !again {
                    ending.0 = None;
                    return;
                }
            }
        });
    }

    /// One listing of every child. It makes the records fresh only when
    /// every child answered.
    ///
    /// A child that answers with an error keeps the rows it had, and the
    /// records stay stale, so the next decision that may need holding lists
    /// it again. A child that does not answer within its bound keeps its rows
    /// too, and from then on is listed on a task of its own that no decision
    /// waits for, until it answers: a wedged child costs one bounded wait, not
    /// one per decision, and the records stay stale until it answers.
    async fn list_children_once(self: &Arc<Self>) {
        let _reading = Reading::begin(&self.settling);
        let epoch = self.settling.epoch.load(AtomicOrdering::SeqCst);
        let (since, prompt): (u64, Vec<LayerHandle>) = {
            let state = self.settling.state.lock();
            let prompt = self
                .children
                .iter()
                .filter(|child| {
                    !state
                        .unresponsive
                        .iter()
                        .any(|slow| Arc::ptr_eq(slow, child))
                })
                .cloned()
                .collect();
            (state.seq, prompt)
        };
        let mut complete = true;
        for child in &self.children {
            if !prompt.iter().any(|prompt| Arc::ptr_eq(prompt, child)) {
                complete = false;
                self.probe_unresponsive(child);
            }
        }
        let cx = Extensions::new();
        let listings = futures::future::join_all(prompt.iter().map(|child| {
            bounded_child_call(&self.settling.cancel, |token| {
                child.list_connections(&cx, Some(token))
            })
        }))
        .await;
        for (child, listing) in prompt.iter().zip(listings) {
            match listing {
                // The update stream is dropped unpolled.
                Ok(Ok((snapshot, _updates))) => {
                    self.observe_snapshot(child, snapshot.connections, since, true);
                }
                Ok(Err(error)) if error.code() == ErrorCode::Unsupported => {}
                Ok(Err(_)) => complete = false,
                Err(_) => {
                    complete = false;
                    self.settling.state.lock().unresponsive.push(child.clone());
                }
            }
        }
        // Every pass decides freshness, so an incomplete one never leaves an
        // earlier pass's stamp in force.
        self.settling.state.lock().fresh_at = complete.then_some(epoch);
    }

    /// List a child that did not answer a listing in time, on a task of its
    /// own, unless one is already doing so. Once it answers, decisions wait
    /// for it again.
    fn probe_unresponsive(self: &Arc<Self>, child: &LayerHandle) {
        {
            let mut state = self.settling.state.lock();
            if state
                .probing
                .iter()
                .any(|probing| Arc::ptr_eq(probing, child))
            {
                return;
            }
            state.probing.push(child.clone());
        }
        let state = Arc::downgrade(self);
        let child = child.clone();
        self.settling.runtime.spawn(async move {
            let Some(strong) = state.upgrade() else {
                return;
            };
            let _reading = Reading::begin(&strong.settling);
            let since = strong.observation_seq();
            let cx = Extensions::new();
            let listing = bounded_child_call(&strong.settling.cancel, |token| {
                child.list_connections(&cx, Some(token))
            })
            .await;
            let answered = listing.is_ok();
            if let Ok(Ok((snapshot, _updates))) = listing {
                strong.observe_snapshot(&child, snapshot.connections, since, true);
            }
            let mut settling = strong.settling.state.lock();
            settling
                .probing
                .retain(|probing| !Arc::ptr_eq(probing, &child));
            if answered {
                settling
                    .unresponsive
                    .retain(|slow| !Arc::ptr_eq(slow, &child));
            }
        });
    }
}

/// Bump the generation for every connection change a child reports and
/// whenever its subscription is (re)established, until `cancel` fires, so a
/// held decision lists the children again. Each child is watched by its own
/// task: a subscription that fails, a stream that errors and a stream that
/// ends are each retried with capped backoff, bumping as they go. A child
/// that publishes no stream, or answers `Unsupported`, is left to the
/// backstop, the table publishes and the forwarded operations that bump for
/// it.
fn spawn_connection_watcher(state: &Arc<RouterState>, cancel: CancellationToken) {
    for child in &state.children {
        let child = child.clone();
        let weak = Arc::downgrade(state);
        let cancel = cancel.clone();
        state.settling.runtime.spawn(async move {
            let bump = || match weak.upgrade() {
                Some(strong) => {
                    strong.settling.notify();
                    true
                }
                None => false,
            };
            let mut attempt = 0u32;
            loop {
                match subscribe_connections(&child, &cancel).await {
                    Ok(((_, Some(mut stream)), token)) => {
                        // Ends the child's side of this subscription however
                        // it is abandoned.
                        let _subscription = CancelOnDrop(token);
                        // Subscribed: a change before this point is seen by
                        // the listing this bump causes, and every later one
                        // arrives on the stream.
                        if !bump() {
                            return;
                        }
                        loop {
                            let next = tokio::select! {
                                biased;
                                () = cancel.cancelled() => return,
                                next = stream.next() => next,
                            };
                            match next {
                                Some(Ok(_)) => attempt = 0,
                                // An error (a lagged or failing bridge) or the
                                // end of the stream: subscribe again.
                                Some(Err(_)) | None => break,
                            }
                            if !bump() {
                                return;
                            }
                        }
                    }
                    Ok(((_, None), _)) | Err(Some(ErrorCode::Unsupported)) => return,
                    Err(_) => {}
                }
                if !bump() {
                    return;
                }
                tokio::select! {
                    biased;
                    () = cancel.cancelled() => return,
                    () = tokio::time::sleep(retry_delay(attempt)) => {}
                }
                attempt = attempt.saturating_add(1);
            }
        });
    }
}

/// A child's connection snapshot and its update stream.
type Subscription = (ConnectionSnapshot, Option<ConnectionUpdateStream>);

/// Subscribe to `child`'s connections, bounded like every other Router call
/// into a child. The token handed to the child is returned with the
/// subscription, because cancelling it may end the stream; it is cancelled
/// when the call fails. `Err` carries the child's error code, or `None` when it did not
/// answer in time.
async fn subscribe_connections(
    child: &LayerHandle,
    cancel: &CancellationToken,
) -> std::result::Result<(Subscription, CancellationToken), Option<ErrorCode>> {
    let token = cancel.child_token();
    let cx = Extensions::new();
    let call = child.list_connections(&cx, Some(token.clone()));
    let result = match tokio::time::timeout(CHILD_ROOT_QUERY_TIMEOUT, call).await {
        Ok(Ok(subscription)) => return Ok((subscription, token)),
        Ok(Err(error)) => Err(Some(error.code())),
        Err(_) => Err(None),
    };
    token.cancel();
    result
}

impl Router {
    /// The child an operation on `url` routes to, or `None` when nothing
    /// routes it. See the module docs for when this holds the operation.
    ///
    /// `Err` only when the caller's token fires while the operation is held
    /// or while the children are listed for it: the operation ends as
    /// cancelled, never anonymously.
    pub(super) async fn route_settled(
        &self,
        url: &Url,
        cancel: Option<&CancellationToken>,
    ) -> Result<Option<LayerHandle>> {
        let mut holding: Option<Holding<'_>> = None;
        // The backstop's own deadline (rule 4): every wait below ends by it,
        // and only a tick moves it, never a change.
        let mut attempt = 0u32;
        let mut deadline = tokio::time::Instant::now() + retry_delay(attempt);
        let mut listed = self.state.settling.listed.subscribe();
        loop {
            // Subscribed BEFORE the table and the records are read, so a
            // change between the read and the wait below is not lost (rule 3).
            let mut changed = self.state.settling.changed.subscribe();
            let fallback = {
                let routes = self.state.routes.read();
                match routes.lookup(url) {
                    None => return Ok(None),
                    Some((root, child))
                        if ovstorage_layer::is_anonymous_scheme_fallback_root(root) =>
                    {
                        child.clone()
                    }
                    Some((_, child)) => return Ok(Some(child.clone())),
                }
            };
            // Rule 1. A table published since the lookup bumped the
            // generation, so the re-check keeps the answer on the table read
            // above.
            if self.state.records_at_rest() && !changed.has_changed().unwrap_or(true) {
                return Ok(Some(fallback));
            }
            // Rule 2: the listing this decision waits for is fixed here, and
            // no tick moves it. Each pass is bounded by its children's
            // bounds, so the wait ends.
            let wanted = self.state.request_listing();
            loop {
                let listing = async {
                    tokio::select! {
                        biased;
                        _ = listed.wait_for(|listed| *listed >= wanted) => true,
                        () = tokio::time::sleep_until(deadline) => false,
                    }
                };
                let ended = match cancel {
                    Some(token) => tokio::select! {
                        biased;
                        () = token.cancelled() => return Err(held_cancelled()),
                        ended = listing => ended,
                    },
                    None => listing.await,
                };
                if ended {
                    break;
                }
                // Rule 4: the deadline passed first. Tick, and read the count
                // directly, in case its wake-up was lost.
                attempt = attempt.saturating_add(1);
                deadline = tokio::time::Instant::now() + retry_delay(attempt);
                if self.state.listed_through(wanted) {
                    break;
                }
            }
            #[cfg(test)]
            BEFORE_SETTLED_CHECK.with(|hook| hook.take().map(|hook| hook()));
            if let Some(route) = self.state.settled_route(url) {
                if changed.has_changed().unwrap_or(false) {
                    continue;
                }
                return Ok(route);
            }
            if holding.is_none() {
                holding = Some(self.begin_holding());
                // The origin only, as an unrouted address is logged elsewhere.
                tracing::debug!(
                    target: "ovstorage.router",
                    router = %self.name,
                    scheme = url.scheme(),
                    address = %ovstorage_layer::origin_only(url),
                    "router: holding an operation whose only route is the anonymous fallback \
                     until a connection being added or awaiting authentication settles"
                );
            }
            // Rule 4: a change ends the wait, and so does the backstop. A
            // tick that is due runs whether or not a change is ready too.
            let woke = async {
                let woke = tokio::select! {
                    biased;
                    () = tokio::time::sleep_until(deadline) => true,
                    woke = changed.changed() => woke.is_ok(),
                };
                if tokio::time::Instant::now() >= deadline {
                    attempt = attempt.saturating_add(1);
                    deadline = tokio::time::Instant::now() + retry_delay(attempt);
                }
                woke
            };
            let woke = match cancel {
                Some(token) => tokio::select! {
                    biased;
                    () = token.cancelled() => return Err(held_cancelled()),
                    woke = woke => woke,
                },
                None => woke.await,
            };
            if !woke {
                // The sender lives in the state this borrow keeps alive, so
                // this arm is unreachable; answering is better than spinning.
                return Ok(Some(fallback));
            }
        }
    }
}

impl Router {
    /// Count one held operation, starting the connection watcher when it is
    /// the first. The watcher's subscriptions live only while something is
    /// held, so a plugin child's stream bridge runs only then.
    fn begin_holding(&self) -> Holding<'_> {
        let settling = &self.state.settling;
        let mut state = settling.state.lock();
        state.holders += 1;
        if state.watcher.is_none() {
            let token = self.cancel.child_token();
            state.watcher = Some(token.clone());
            spawn_connection_watcher(&self.state, token);
        }
        Holding(settling)
    }
}

fn held_cancelled() -> Error {
    Error::new(
        ErrorCode::Cancelled,
        "cancelled while held for a connection being added or awaiting authentication; the \
         address's only route is the anonymous fallback",
    )
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::time::Duration;

    use tokio::sync::Semaphore;

    use super::*;

    /// Whether `connection` is parked awaiting authentication with no roots
    /// published: the state in which it may later publish a root that serves an
    /// address the anonymous fallback would otherwise answer.
    ///
    /// `AuthFailed` is not parked: the credential was refused, and the connection
    /// answers nothing until a host supplies another one. An `AwaitingAuth`
    /// connection that already publishes roots is not parked either; the addresses
    /// it serves route to it.
    fn is_parked(connection: &Connection) -> bool {
        awaiting_roots(connection)
    }

    /// An address on a private container the owner's connection serves once
    /// it is added and authenticated.
    const ADDRESS: &str = "held://private-container/scene.usd";
    const ROOT: &str = "held://private-container/";
    /// A root the owner publishes from the start, and the one a resumed
    /// connection publishes when it serves something else.
    const OTHER_ROOT: &str = "held://other-container/";
    const THIRD_ADDRESS: &str = "held://private-container/third.usd";
    const OTHER_ADDRESS: &str = "held://other-container/scene.usd";

    fn root_info(root: &str, layer: &str) -> RootInfo {
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            case_insensitive: false,
            reads_in_place: false,
            root: Url::parse(root).unwrap(),
            display_name: None,
            layer_kind: layer.to_string(),
            connection_id: None,
            owning_target: Some(layer.to_string()),
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
        }
    }

    fn answer(address: Url) -> ObjectInfo {
        ObjectInfo::from((
            address,
            BackendItemInfo {
                kind: ObjectKind::File,
                ..BackendItemInfo::default()
            },
        ))
    }

    /// Publishes a marked scheme root (`held:///` unless told otherwise), as a
    /// layer granted a fallback for the scheme does, and counts what it
    /// answers.
    struct Fallback {
        marker: &'static str,
        scheme: &'static str,
        stats: AtomicUsize,
        /// Makes every `list_address_roots` fail, so a Router catch-up fails.
        fail_roots: AtomicBool,
        /// `list_address_roots` calls answered so far.
        roots_calls: AtomicUsize,
        /// Makes the next `list_address_roots` wait at a gate.
        gate_roots: AtomicBool,
        roots_entered: Semaphore,
        roots_gate: Semaphore,
    }

    impl Fallback {
        fn new(marker: &'static str) -> Arc<Self> {
            Self::for_scheme(marker, "held")
        }

        fn for_scheme(marker: &'static str, scheme: &'static str) -> Arc<Self> {
            Arc::new(Self {
                marker,
                scheme,
                stats: AtomicUsize::new(0),
                fail_roots: AtomicBool::new(false),
                roots_calls: AtomicUsize::new(0),
                gate_roots: AtomicBool::new(false),
                roots_entered: Semaphore::new(0),
                roots_gate: Semaphore::new(0),
            })
        }

        fn served(&self) -> usize {
            self.stats.load(Ordering::SeqCst)
        }

        /// The scheme's fallback root, marked with this child's marker.
        fn root(&self) -> RootInfo {
            let mut root = root_info(&format!("{}:///", self.scheme), "fallback");
            root.owning_target = None;
            root.visible = false;
            root.visibility = AddressVisibility::Hidden;
            root.user_metadata.insert(
                SCHEME_FALLBACK_METADATA_KEY.to_string(),
                self.marker.to_string(),
            );
            assert!(is_scheme_fallback_root(&root));
            root
        }
    }

    #[async_trait]
    impl Layer for Fallback {
        fn name(&self) -> &str {
            "fallback"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("fallback", LayerType::Backend, false)
        }

        fn owned_targets(&self) -> Vec<String> {
            vec!["fallback".to_string()]
        }

        async fn list_address_roots(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            self.roots_calls.fetch_add(1, Ordering::SeqCst);
            if self.gate_roots.swap(false, Ordering::SeqCst) {
                self.roots_entered.add_permits(1);
                self.roots_gate.acquire().await.unwrap().forget();
            }
            if self.fail_roots.load(Ordering::SeqCst) {
                return Err(Error::new(ErrorCode::Transient, "roots unavailable"));
            }
            Ok((
                RootInfoSnapshot {
                    roots: vec![self.root()],
                    updates: false,
                },
                None,
            ))
        }

        fn root_info_for_cached(&self, _url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
            Some(Ok(self.root()))
        }

        async fn root_info_for(
            &self,
            _url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            Ok(self.root())
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            self.stats.fetch_add(1, Ordering::SeqCst);
            Ok(answer(request.input.address))
        }
    }

    #[derive(Clone, Copy)]
    enum AddOutcome {
        /// Bind [`ROOT`] and authenticate.
        Serve,
        /// Register the connection parked awaiting authentication, with no
        /// roots, as a deployment whose auth endpoint is unreachable does.
        Park,
        /// Refuse the add.
        Fail,
    }

    /// Owns one connection. Its add can be held open on a gate, and a parked
    /// connection can resume through a credential update or on its own.
    struct Owner {
        roots: RwLock<Vec<RootInfo>>,
        connection: Mutex<Option<Connection>>,
        outcome: AddOutcome,
        hold_add: bool,
        add_entered: Semaphore,
        add_gate: Semaphore,
        changes: broadcast::Sender<RootInfoChange>,
        stats: AtomicUsize,
        /// Whether a resume through a credential update announces its roots
        /// on the update stream. When it does not, only the Router's own
        /// catch-up can publish them.
        announce_credential_resume: AtomicBool,
        /// Connection updates this child publishes on its own stream; `None`
        /// is an error frame.
        connection_changes: broadcast::Sender<Option<ConnectionChange>>,
        /// Ends every connection stream handed out so far.
        stream_end: Mutex<CancellationToken>,
        /// Whether `list_connections` hands out an update stream at all.
        streams: AtomicBool,
        /// Every `list_connections` fails while set.
        listings_fail: AtomicBool,
        /// Changes send no frame while set, as one made before a subscription
        /// began reaches only that subscription's snapshot.
        quiet: AtomicBool,
        /// What the NEXT `list_connections` does; later ones are plain.
        next_listing: Mutex<Listing>,
        listing_entered: Semaphore,
        listing_gate: Semaphore,
        /// `remove_connection` removes the connection and then answers
        /// `CommitAmbiguous`, as a nested Router whose catch-up failed does.
        remove_reports_ambiguous: AtomicBool,
        /// The sign-in is refused: the connection ends `AuthFailed`.
        sign_in_refused: AtomicBool,
        /// The next root listing refuses the connection first, as a child
        /// whose credential is refused while an add's catch-up runs does.
        refuse_during_roots: AtomicBool,
        /// Counts `list_connections` calls.
        listings: AtomicUsize,
        /// The addresses `stat` answered.
        served_addresses: Mutex<Vec<String>>,
        /// Makes `list_connections` never answer.
        hang_listings: AtomicBool,
        /// Makes `list_connections` report the connection twice under one
        /// key, as a child with two targets can.
        twin_rows: AtomicBool,

        /// How long every `list_connections` takes to answer.
        listing_delay: Mutex<Duration>,
        /// The next `list_connections` reports no connections, as a listing
        /// filtered for a caller who may not see them does.
        hide_next_listing: AtomicBool,
        /// A credential update leaves the connection anonymous with no
        /// addresses and waits at a gate before it discovers and publishes
        /// its root, as a layer whose update resumes a parked connection
        /// without a session hook does.
        anonymous_update: AtomicBool,
        update_entered: Semaphore,
        update_gate: Semaphore,
    }

    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Listing {
        Plain,
        /// Wait at the gate, then read the connection: the answer reflects
        /// whatever happened while it waited.
        GateThenRead,
        /// Read the connection, then wait at the gate: the answer is stale by
        /// whatever happened while it waited.
        ReadThenGate,
    }

    impl Owner {
        fn new(outcome: AddOutcome, hold_add: bool) -> Arc<Self> {
            Arc::new(Self {
                roots: RwLock::new(vec![root_info(OTHER_ROOT, "owner")]),
                connection: Mutex::new(None),
                outcome,
                hold_add,
                add_entered: Semaphore::new(0),
                add_gate: Semaphore::new(0),
                changes: broadcast::channel(16).0,
                stats: AtomicUsize::new(0),
                announce_credential_resume: AtomicBool::new(false),
                connection_changes: broadcast::channel(16).0,
                stream_end: Mutex::new(CancellationToken::new()),
                streams: AtomicBool::new(true),
                listings_fail: AtomicBool::new(false),
                quiet: AtomicBool::new(false),
                next_listing: Mutex::new(Listing::Plain),
                listing_entered: Semaphore::new(0),
                listing_gate: Semaphore::new(0),
                remove_reports_ambiguous: AtomicBool::new(false),
                sign_in_refused: AtomicBool::new(false),
                refuse_during_roots: AtomicBool::new(false),
                listings: AtomicUsize::new(0),
                served_addresses: Mutex::new(Vec::new()),
                hang_listings: AtomicBool::new(false),
                twin_rows: AtomicBool::new(false),

                listing_delay: Mutex::new(Duration::ZERO),
                hide_next_listing: AtomicBool::new(false),
                anonymous_update: AtomicBool::new(false),
                update_entered: Semaphore::new(0),
                update_gate: Semaphore::new(0),
            })
        }

        fn refused() -> Connection {
            Self::connection(
                ConnectionAuthState::AuthFailed {
                    error: Error::new(ErrorCode::PermissionDenied, "refused"),
                    attempts: 1,
                },
                Vec::new(),
            )
        }

        /// Replace the connection's row and say so on the connection stream,
        /// as a connection set does on every change.
        fn set_connection(&self, connection: Option<Connection>) {
            *self.connection.lock() = connection.clone();
            if self.quiet.load(Ordering::SeqCst) {
                return;
            }
            let change = match connection {
                Some(connection) => ConnectionChange::Updated(connection),
                None => ConnectionChange::Removed {
                    id: ConnectionId("deployment".to_string()),
                },
            };
            let _ = self.connection_changes.send(Some(change));
        }

        /// Replace the connection's row outside the Router; only the
        /// connection stream says so.
        fn update_out_of_band(&self, connection: Connection) {
            self.set_connection(Some(connection));
        }

        /// End every connection stream handed out so far, without a final
        /// frame.
        fn end_connection_streams(&self) {
            std::mem::replace(&mut *self.stream_end.lock(), CancellationToken::new()).cancel();
        }

        /// Send an error frame on every connection stream.
        fn fail_connection_streams(&self) {
            let _ = self.connection_changes.send(None);
        }

        /// A child with no connection update stream.
        fn without_a_stream(outcome: AddOutcome) -> Arc<Self> {
            let owner = Self::new(outcome, false);
            owner.streams.store(false, Ordering::SeqCst);
            owner
        }

        /// A child whose connection parked before any Router existed, as one
        /// built from its own layer config does.
        fn already_parked() -> Arc<Self> {
            let owner = Self::new(AddOutcome::Park, false);
            *owner.connection.lock() = Some(Self::parked_connection());
            owner
        }

        fn parked_connection() -> Connection {
            Self::connection(
                ConnectionAuthState::AwaitingAuth {
                    reason: AuthReason::BackendUnreachable,
                    last_attempt: None,
                },
                Vec::new(),
            )
        }

        fn arm_listing(&self, listing: Listing) {
            *self.next_listing.lock() = listing;
        }

        /// Wait until the armed listing has reached its gate.
        async fn listing_reached_gate(&self) {
            self.listing_entered.acquire().await.unwrap().forget();
        }

        fn release_listing(&self) {
            self.listing_gate.add_permits(1);
        }

        /// The connection goes away without passing through the Router, and
        /// the child says so on its connection stream only: it published no
        /// roots, so its root stream has nothing to say.
        fn remove_out_of_band(&self) {
            self.set_connection(None);
        }

        fn served(&self) -> usize {
            self.stats.load(Ordering::SeqCst)
        }

        fn connection(auth_state: ConnectionAuthState, addresses: Vec<Url>) -> Connection {
            Connection {
                id: ConnectionId("deployment".to_string()),
                backend_kind: "owner".to_string(),
                display_name: "deployment".to_string(),
                source: ConnectionSource::Runtime { persisted: false },
                capabilities: Capabilities::empty(),
                current_addresses: addresses,
                auth_state,
                last_probed: None,
                user_metadata: UserMetadata::new(),
                owning_target: Some("owner".to_string()),
                access_mode: None,
                visible: None,
                realm: None,
            }
        }

        fn authenticated() -> ConnectionAuthState {
            ConnectionAuthState::Authenticated {
                last_authenticated_at: std::time::SystemTime::now(),
                expires_at: None,
            }
        }

        /// Authenticate the connection and publish `root` for it.
        fn covering(roots: &[RootInfo], url: &Url) -> Result<RootInfo> {
            roots
                .iter()
                .find(|root| url.as_str().starts_with(root.root.as_str()))
                .cloned()
                .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no owner root covers the address"))
        }

        fn resume(&self, root: &str) -> Connection {
            self.resume_as(root, Self::authenticated())
        }

        /// Resume in `auth_state`, publishing `root`.
        fn resume_as(&self, root: &str, auth_state: ConnectionAuthState) -> Connection {
            let url = Url::parse(root).unwrap();
            self.roots.write().push(root_info(root, "owner"));
            let connection = Self::connection(auth_state, vec![url]);
            self.set_connection(Some(connection.clone()));
            connection
        }

        fn announce(&self) {
            let roots = self.roots.read().clone();
            let _ = self.changes.send(RootInfoChange::Snapshot(roots));
        }

        /// A resume that does not pass through the Router, such as a
        /// background refresh: the child publishes the roots on its stream.
        fn resume_out_of_band(&self, root: &str) {
            self.resume(root);
            self.announce();
        }
    }

    #[async_trait]
    impl Layer for Owner {
        fn name(&self) -> &str {
            "owner"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("owner", LayerType::Backend, true)
        }

        fn owned_targets(&self) -> Vec<String> {
            vec!["owner".to_string()]
        }

        async fn list_address_roots(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            if self.refuse_during_roots.swap(false, Ordering::SeqCst) {
                self.set_connection(Some(Self::refused()));
            }
            let stream: RootInfoUpdateStream = Box::pin(
                BroadcastStream::new(self.changes.subscribe()).map(|change| {
                    change.map_err(|e| Error::new(ErrorCode::Internal, e.to_string()))
                }),
            );
            Ok((
                RootInfoSnapshot {
                    roots: self.roots.read().clone(),
                    updates: true,
                },
                Some(stream),
            ))
        }

        fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
            Some(Self::covering(&self.roots.try_read()?, url))
        }

        async fn root_info_for(
            &self,
            url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            Self::covering(&self.roots.read(), url)
        }

        async fn list_connections(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            self.listings.fetch_add(1, Ordering::SeqCst);
            if self.hang_listings.load(Ordering::SeqCst) {
                std::future::pending::<()>().await;
            }
            let delay = *self.listing_delay.lock();
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            if self.listings_fail.load(Ordering::SeqCst) {
                return Err(Error::new(ErrorCode::Transient, "listing unavailable"));
            }
            let listing = std::mem::replace(&mut *self.next_listing.lock(), Listing::Plain);
            // Subscribed before the row is read, as a connection set does.
            let end = self.stream_end.lock().clone();
            let stream: ConnectionUpdateStream = Box::pin(
                BroadcastStream::new(self.connection_changes.subscribe())
                    .map(|change| match change {
                        Ok(Some(change)) => Ok(change),
                        Ok(None) => Err(Error::new(ErrorCode::Transient, "stream failed")),
                        Err(e) => Err(Error::new(ErrorCode::Internal, e.to_string())),
                    })
                    .take_until(end.cancelled_owned()),
            );
            let hide = self.hide_next_listing.swap(false, Ordering::SeqCst);
            let read = || {
                let mut rows = self.connection.lock().iter().cloned().collect::<Vec<_>>();
                if self.twin_rows.load(Ordering::SeqCst) {
                    rows.extend(rows.clone());
                }

                if hide {
                    rows.clear();
                }
                rows
            };
            let connections = match listing {
                Listing::Plain => read(),
                Listing::GateThenRead => {
                    self.listing_entered.add_permits(1);
                    self.listing_gate.acquire().await.unwrap().forget();
                    read()
                }
                Listing::ReadThenGate => {
                    let connections = read();
                    self.listing_entered.add_permits(1);
                    self.listing_gate.acquire().await.unwrap().forget();
                    connections
                }
            };
            let streams = self.streams.load(Ordering::SeqCst);
            Ok((
                ConnectionSnapshot {
                    connections,
                    updates: streams,
                },
                streams.then_some(stream),
            ))
        }

        /// An interactive sign-in that completes at once, as a host's
        /// `authenticate_connection` flow ends: the connection resumes and
        /// its roots are announced on no stream, as a services-client
        /// connection's are installed only in its own table.
        async fn authenticate_connection(
            &self,
            _request: Request<AuthenticateRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<AuthEventStream> {
            if self.sign_in_refused.load(Ordering::SeqCst) {
                self.set_connection(Some(Self::refused()));
                return Ok(Box::new(std::iter::once(Ok(AuthEvent::Failed {
                    error: Error::new(ErrorCode::PermissionDenied, "refused"),
                }))));
            }
            let connection = self.resume(ROOT);
            Ok(Box::new(std::iter::once(Ok(AuthEvent::Succeeded {
                connection: Box::new(connection),
                credentials: None,
            }))))
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            self.stats.fetch_add(1, Ordering::SeqCst);
            self.served_addresses
                .lock()
                .push(request.input.address.to_string());
            Ok(answer(request.input.address))
        }

        async fn add_connection(
            &self,
            _request: Request<LayerConnectionRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            if self.hold_add {
                self.add_entered.add_permits(1);
                self.add_gate.acquire().await.unwrap().forget();
            }
            match self.outcome {
                AddOutcome::Serve => Ok(self.resume(ROOT)),
                AddOutcome::Park => {
                    let connection = Self::parked_connection();
                    self.set_connection(Some(connection.clone()));
                    Ok(connection)
                }
                AddOutcome::Fail => Err(Error::new(ErrorCode::Transient, "the add failed")),
            }
        }

        async fn update_connection_credentials(
            &self,
            _request: Request<UpdateConnectionCredentialsRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            let connection = if self.anonymous_update.load(Ordering::SeqCst) {
                self.set_connection(Some(Self::connection(
                    ConnectionAuthState::Anonymous,
                    Vec::new(),
                )));
                self.update_entered.add_permits(1);
                self.update_gate.acquire().await.unwrap().forget();
                self.resume_as(ROOT, ConnectionAuthState::Anonymous)
            } else {
                self.resume(ROOT)
            };
            if self.announce_credential_resume.load(Ordering::SeqCst) {
                self.announce();
            }
            Ok(connection)
        }

        async fn remove_connection(
            &self,
            _key: Request<ConnectionKey>,
            _cancel: Option<CancellationToken>,
        ) -> Result<()> {
            self.set_connection(None);
            if self.remove_reports_ambiguous.load(Ordering::SeqCst) {
                return Err(Error::new(
                    ErrorCode::CommitAmbiguous,
                    "removed, but the catch-up failed",
                ));
            }
            Ok(())
        }
    }

    async fn graph(owner: &Arc<Owner>, fallback: &Arc<Fallback>) -> LayerHandle {
        RouterFactoryImpl
            .create_router(
                "router",
                &LayerConfig::new(),
                vec![
                    owner.clone() as LayerHandle,
                    fallback.clone() as LayerHandle,
                ],
                None,
            )
            .await
            .unwrap()
    }

    fn add_request() -> Request<LayerConnectionRequest> {
        Request::new(LayerConnectionRequest {
            target: "owner".to_string(),
            connection: ConnectionRequest {
                backend_kind: "owner".to_string(),
                config: HashMap::new(),
                credentials: SecretBundle::default(),
                persist: false,
                display_name: None,
            },
        })
    }

    fn key() -> ConnectionKey {
        ConnectionKey {
            target: "owner".to_string(),
            id: ConnectionId("deployment".to_string()),
        }
    }

    fn stat(address: &str) -> Request<StatRequest> {
        Request::new(StatRequest {
            address: Url::parse(address).unwrap(),
            options: StatOptions::default(),
        })
    }

    fn open(
        router: &LayerHandle,
        address: &str,
        cancel: Option<CancellationToken>,
    ) -> tokio::task::JoinHandle<Result<ObjectInfo>> {
        let router = router.clone();
        let request = stat(address);
        tokio::spawn(async move { router.stat(request, cancel).await })
    }

    /// Let every task run until each is waiting on something only the test can
    /// release. The clock is paused, so this returns once the runtime is idle.
    async fn quiesce() {
        tokio::time::sleep(Duration::from_secs(1)).await;
    }

    async fn park(router: &LayerHandle) {
        let parked = router.add_connection(add_request(), None).await.unwrap();
        assert!(is_parked(&parked), "premise: the add parks the connection");
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_issued_during_a_slow_add_is_served_by_that_connection() {
        let owner = Owner::new(AddOutcome::Serve, true);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        let adding = {
            let router = router.clone();
            tokio::spawn(async move { router.add_connection(add_request(), None).await })
        };
        owner.add_entered.acquire().await.unwrap().forget();

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished(), "the open waits for the add");
        assert_eq!(fallback.served(), 0, "nothing was answered anonymously");

        owner.add_gate.add_permits(1);
        adding.await.unwrap().unwrap();
        opening.await.unwrap().unwrap();
        assert_eq!(owner.served(), 1, "the added connection served the open");
        assert_eq!(fallback.served(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_issued_while_parked_is_served_once_a_credential_update_resumes_it() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the open waits for the parked connection"
        );
        assert_eq!(fallback.served(), 0);

        // The child announces nothing, so only the Router's own catch-up can
        // publish the resumed connection's root before the open is released.
        router
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: key(),
                    credentials: SecretBundle::default(),
                }),
                None,
            )
            .await
            .unwrap();
        opening.await.unwrap().unwrap();
        assert_eq!(owner.served(), 1, "the resumed connection served the open");
        assert_eq!(fallback.served(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_issued_while_parked_is_served_once_the_connection_resumes_on_its_own() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.resume_out_of_band(ROOT);
        opening.await.unwrap().unwrap();
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_open_whose_operation_is_cancelled_ends_cancelled() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;

        let cancel = CancellationToken::new();
        let opening = open(&router, ADDRESS, Some(cancel.clone()));
        quiesce().await;
        assert!(!opening.is_finished());
        cancel.cancel();
        let error = opening.await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(
            fallback.served(),
            0,
            "a cancelled open is never answered anonymously"
        );
        assert_eq!(owner.served(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_open_takes_the_fallback_when_the_add_fails() {
        let owner = Owner::new(AddOutcome::Fail, true);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        let adding = {
            let router = router.clone();
            tokio::spawn(async move { router.add_connection(add_request(), None).await })
        };
        owner.add_entered.acquire().await.unwrap().forget();
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.add_gate.add_permits(1);
        assert!(adding.await.unwrap().is_err());
        opening.await.unwrap().unwrap();
        assert_eq!(
            fallback.served(),
            1,
            "with nothing settling, the fallback answers"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_open_takes_the_fallback_when_the_parked_connection_is_removed() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        router
            .remove_connection(Request::new(key()), None)
            .await
            .unwrap();
        opening.await.unwrap().unwrap();
        assert_eq!(fallback.served(), 1);
    }

    #[tokio::test(start_paused = true)]
    async fn a_held_open_takes_the_fallback_when_the_connection_resumes_with_other_roots() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.resume_out_of_band("held://third-container/");
        opening.await.unwrap().unwrap();
        assert_eq!(
            fallback.served(),
            1,
            "no root it published matches the open"
        );
        assert_eq!(owner.served(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn an_open_a_published_root_serves_is_not_held_during_an_add() {
        let owner = Owner::new(AddOutcome::Serve, true);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        let adding = {
            let router = router.clone();
            tokio::spawn(async move { router.add_connection(add_request(), None).await })
        };
        owner.add_entered.acquire().await.unwrap().forget();

        router.stat(stat(OTHER_ADDRESS), None).await.unwrap();
        assert_eq!(owner.served(), 1);

        owner.add_gate.add_permits(1);
        adding.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn a_signed_in_fallback_is_not_held_during_an_add() {
        let owner = Owner::new(AddOutcome::Serve, true);
        let fallback = Fallback::for_scheme(SCHEME_FALLBACK_SIGNED_IN, "omniverse");
        let router = graph(&owner, &fallback).await;
        let adding = {
            let router = router.clone();
            tokio::spawn(async move { router.add_connection(add_request(), None).await })
        };
        owner.add_entered.acquire().await.unwrap().forget();

        router
            .stat(stat("omniverse://server/scene.usd"), None)
            .await
            .unwrap();
        assert_eq!(
            fallback.served(),
            1,
            "a signed-in fallback carries a credential"
        );

        owner.add_gate.add_permits(1);
        adding.await.unwrap().unwrap();
    }

    #[tokio::test(start_paused = true)]
    async fn with_nothing_settling_the_fallback_answers_at_once() {
        let owner = Owner::new(AddOutcome::Serve, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1);
        // And an added connection that serves the address takes it from then on.
        router.add_connection(add_request(), None).await.unwrap();
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 1);
    }

    // The case matrix: each source of change to the records, at each moment
    // it can land relative to a decision: before the open, during the wait,
    // and during a held decision's listing (`GateThenRead` seeing the change,
    // `ReadThenGate` missing it). A decision awaits nothing between reading
    // the records and dispatching, and subscribes to the generation before it
    // reads, so a change in between re-routes it (rule 3).

    fn credential_update() -> Request<UpdateConnectionCredentialsRequest> {
        Request::new(UpdateConnectionCredentialsRequest {
            key: key(),
            credentials: SecretBundle::default(),
        })
    }

    /// Await a held open, failing rather than hanging when nothing releases
    /// it. The clock is paused, so the bound passes only once the runtime is
    /// idle.
    async fn finish(opening: tokio::task::JoinHandle<Result<ObjectInfo>>) {
        tokio::time::timeout(Duration::from_secs(60), opening)
            .await
            .expect("the held open was never released")
            .unwrap()
            .unwrap();
    }

    /// Run a sign-in to completion, pulling the stream on a plain thread with
    /// no runtime entered, as a host does.
    async fn sign_in(router: &LayerHandle) {
        let stream = router
            .authenticate_connection(
                Request::new(AuthenticateRequest {
                    key: key(),
                    capability: InteractiveAuthCapability::default(),
                    auto_open_browser: false,
                }),
                None,
            )
            .await
            .unwrap();
        let (sender, receiver) = tokio::sync::oneshot::channel();
        std::thread::spawn(move || {
            assert!(
                tokio::runtime::Handle::try_current().is_err(),
                "premise: the stream is pulled outside the runtime"
            );
            let _ = sender.send(stream.collect::<Vec<_>>());
        });
        let events = receiver.await.unwrap();
        assert!(matches!(
            events.as_slice(),
            [Ok(AuthEvent::Succeeded { .. } | AuthEvent::Failed { .. })]
        ));
    }

    /// End the owner's connection stream, which wakes the held decision, and
    /// wait until the next listing of the owner has reached the armed gate.
    async fn relist_through(owner: &Owner, listing: Listing) {
        owner.arm_listing(listing);
        owner.end_connection_streams();
        owner.listing_reached_gate().await;
    }

    /// Connection update on the child's stream × during the wait.
    #[tokio::test(start_paused = true)]
    async fn a_connection_removed_on_the_childs_own_stream_releases_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.remove_out_of_band();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// Connection update on the child's stream × before the open.
    #[tokio::test(start_paused = true)]
    async fn a_connection_removed_before_the_open_holds_nothing() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        owner.remove_out_of_band();
        quiesce().await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1);
    }

    /// A connection that parks between two opens on an idle Router holds the
    /// second (Redline, PRRT_kwDOSVBC787DUbqk).
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_parks_between_opens_holds_the_next_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.update_out_of_band(Owner::refused());
        quiesce().await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1, "a refused connection holds nothing");

        owner.update_out_of_band(Owner::parked_connection());
        quiesce().await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished(), "the second open was not held");
        assert_eq!(fallback.served(), 1);

        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 1);
    }

    /// Root change × before the open.
    #[tokio::test(start_paused = true)]
    async fn a_connection_resumed_before_the_open_serves_it() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        owner.resume_out_of_band(ROOT);
        quiesce().await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 0);
    }

    /// Forwarded sign-in × during the wait: the stream is pulled off the
    /// runtime, and the child announces no roots.
    #[tokio::test(start_paused = true)]
    async fn a_sign_in_that_succeeds_serves_the_held_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        sign_in(&router).await;
        finish(opening).await;
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 0);
    }

    /// Connection update on the child's stream × during the wait: a refusal
    /// out of band (Relay, PRRT_kwDOSVBC787DUQlb).
    #[tokio::test(start_paused = true)]
    async fn a_connection_refused_on_its_stream_releases_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.update_out_of_band(Owner::refused());
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// A parked connection that resumes with no roots, and whose child
    /// announces nothing (its root set did not change), settles on the
    /// connection's own update (Relay, PRRT_kwDOSVBC787DUjLQ and 4902194615).
    #[tokio::test(start_paused = true)]
    async fn a_resumed_connection_that_discovers_nothing_releases_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.update_out_of_band(Owner::connection(Owner::authenticated(), Vec::new()));
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// The same, with the resume landing while nothing is held: nothing
    /// watched the update, and the next open's listing shows the connection
    /// authenticated with no roots, which holds nothing, so the fallback
    /// answers without waiting (Relay, 4902194615).
    #[tokio::test(start_paused = true)]
    async fn a_connection_that_resumed_with_no_roots_while_nothing_was_held_holds_nothing() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        owner.update_out_of_band(Owner::connection(Owner::authenticated(), Vec::new()));
        quiesce().await;

        let started = tokio::time::Instant::now();
        finish(open(&router, ADDRESS, None)).await;
        assert!(
            started.elapsed() < RETRY_BASE * 2,
            "an authenticated connection with no roots held the open: {:?}",
            started.elapsed()
        );
        assert_eq!(fallback.served(), 1);
    }

    /// Forwarded removal that answers an error after removing (Relay,
    /// PRRT_kwDOSVBC787DUQwz): the child's stream says what happened.
    #[tokio::test(start_paused = true)]
    async fn a_removal_answering_an_error_still_releases_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.remove_reports_ambiguous.store(true, Ordering::SeqCst);
        let removed = router.remove_connection(Request::new(key()), None).await;
        assert_eq!(removed.unwrap_err().code(), ErrorCode::CommitAmbiguous);
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// Forwarded sign-in refused × during the wait (Relay,
    /// PRRT_kwDOSVBC787DUQyO).
    #[tokio::test(start_paused = true)]
    async fn a_refused_sign_in_releases_the_open_to_the_fallback() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.sign_in_refused.store(true, Ordering::SeqCst);
        sign_in(&router).await;
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
        assert_eq!(owner.served(), 0);
    }

    /// A resume catch-up that fails is retried on its own until it publishes
    /// (Redline, PRRT_kwDOSVBC787DUbqc): nothing announces, and an unrelated
    /// anonymous open is answered once the failure clears.
    #[tokio::test(start_paused = true)]
    async fn a_failed_resume_catch_up_is_retried_until_it_publishes() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        fallback.fail_roots.store(true, Ordering::SeqCst);
        router
            .update_connection_credentials(credential_update(), None)
            .await
            .unwrap();
        quiesce().await;
        assert!(!opening.is_finished(), "released after a failed catch-up");
        assert_eq!(fallback.served(), 0);

        fallback.fail_roots.store(false, Ordering::SeqCst);
        finish(opening).await;
        assert_eq!(owner.served(), 1, "the retried catch-up published the root");
        let unrelated = open(&router, "held://unrelated-public/x.usd", None);
        finish(unrelated).await;
        assert_eq!(fallback.served(), 1);
    }

    /// A catch-up being retried ends when its connection is removed: the open
    /// is released while the roots still fail.
    #[tokio::test(start_paused = true)]
    async fn a_retried_catch_up_ends_when_the_connection_is_removed() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        fallback.fail_roots.store(true, Ordering::SeqCst);
        router
            .update_connection_credentials(credential_update(), None)
            .await
            .unwrap();
        quiesce().await;
        assert!(!opening.is_finished());

        owner.remove_out_of_band();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
        // The retry loop stopped with the connection: no further catch-up
        // reads the failing child.
        let calls = fallback.roots_calls.load(Ordering::SeqCst);
        tokio::time::sleep(RETRY_MAX * 10).await;
        assert_eq!(fallback.roots_calls.load(Ordering::SeqCst), calls);
    }

    /// The same, with the only held open cancelled before the removal, so no
    /// stream is watched when it lands (Relay, 4902195889): the retry re-reads
    /// the child and stops.
    #[tokio::test(start_paused = true)]
    async fn a_retried_catch_up_ends_when_the_connection_is_removed_with_nothing_held() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let cancel = CancellationToken::new();
        let opening = open(&router, ADDRESS, Some(cancel.clone()));
        quiesce().await;

        fallback.fail_roots.store(true, Ordering::SeqCst);
        router
            .update_connection_credentials(credential_update(), None)
            .await
            .unwrap();
        quiesce().await;
        cancel.cancel();
        let error = opening.await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);

        owner.remove_out_of_band();
        tokio::time::sleep(RETRY_MAX * 2).await;
        let calls = fallback.roots_calls.load(Ordering::SeqCst);
        tokio::time::sleep(RETRY_MAX * 10).await;
        assert_eq!(
            fallback.roots_calls.load(Ordering::SeqCst),
            calls,
            "the catch-up kept retrying for a removed connection"
        );
    }

    /// Listing fails × before the open, on a child already parked: an
    /// unanswered child holds nothing, and the next decision lists it again
    /// and finds the parked connection.
    #[tokio::test(start_paused = true)]
    async fn a_failed_first_subscription_is_retried() {
        let owner = Owner::already_parked();
        owner.listings_fail.store(true, Ordering::SeqCst);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1, "nothing is known to be settling");

        owner.listings_fail.store(false, Ordering::SeqCst);
        quiesce().await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished(), "the recovered view holds the open");
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 1);
    }

    /// Subscription fails × during the wait, then the connection is removed
    /// while no stream reports it (Redline, PRRT_kwDOSVBC787DUbql): the open
    /// stays held on the last known view, and is released once the watch
    /// re-subscribes.
    #[tokio::test(start_paused = true)]
    async fn a_removal_while_the_subscription_fails_releases_the_open_once_it_recovers() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        owner.listings_fail.store(true, Ordering::SeqCst);
        owner.end_connection_streams();
        quiesce().await;
        owner.remove_out_of_band();
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "a child last seen settling still holds"
        );

        owner.listings_fail.store(false, Ordering::SeqCst);
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// Stream ends × during the wait, after the row was cleared with no frame
    /// (Redline, PRRT_kwDOSVBC787DUbql): the new snapshot releases the open.
    #[tokio::test(start_paused = true)]
    async fn a_stream_that_ends_is_read_again() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        *owner.connection.lock() = None;
        owner.end_connection_streams();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// Stream error × during the wait, after the row was cleared with no frame.
    #[tokio::test(start_paused = true)]
    async fn a_stream_error_is_read_again() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        *owner.connection.lock() = None;
        owner.fail_connection_streams();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// Stream ends × before the open, with nothing settling and the child not
    /// answering: a broken child holds nothing it has no claim on.
    #[tokio::test(start_paused = true)]
    async fn a_child_that_cannot_be_observed_holds_nothing_it_was_not_holding() {
        let owner = Owner::new(AddOutcome::Serve, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.listings_fail.store(true, Ordering::SeqCst);
        owner.end_connection_streams();
        quiesce().await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1);
    }

    /// Root change × during a held decision's listing that sees it.
    #[tokio::test(start_paused = true)]
    async fn a_root_published_during_a_held_listing_is_routed_to() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        relist_through(&owner, Listing::GateThenRead).await;

        owner.resume_out_of_band(ROOT);
        owner.release_listing();
        finish(opening).await;
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 0);
    }

    /// Connection removed × during a held decision's listing whose snapshot
    /// misses it: the stream's frame wakes the decision, which lists again.
    #[tokio::test(start_paused = true)]
    async fn a_connection_removed_during_a_stale_held_listing_releases_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        relist_through(&owner, Listing::ReadThenGate).await;

        owner.remove_out_of_band();
        owner.release_listing();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// Forwarded add × during a decision's listing that predates it: the
    /// stale snapshot does not drop the parked connection the add recorded.
    #[tokio::test(start_paused = true)]
    async fn a_connection_parked_during_a_stale_listing_holds_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.arm_listing(Listing::ReadThenGate);
        let opening = open(&router, ADDRESS, None);
        owner.listing_reached_gate().await;
        // No frame for the add: the listing, read before it, is the only
        // other report, and it predates it.
        owner.quiet.store(true, Ordering::SeqCst);
        park(&router).await;
        owner.quiet.store(false, Ordering::SeqCst);
        owner.release_listing();
        quiesce().await;

        assert!(!opening.is_finished(), "a stale listing released the open");
        assert_eq!(fallback.served(), 0);
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// A child with no connection stream is followed through what the
    /// operations forwarded to it return: a park, then a credential resume.
    #[tokio::test(start_paused = true)]
    async fn a_child_without_a_connection_stream_is_followed_through_forwarded_operations() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        router
            .update_connection_credentials(credential_update(), None)
            .await
            .unwrap();
        finish(opening).await;
        assert_eq!(owner.served(), 1);
        assert_eq!(fallback.served(), 0);
    }

    /// The same child, signed in through the Router.
    #[tokio::test(start_paused = true)]
    async fn a_sign_in_on_a_child_without_a_connection_stream_serves_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        sign_in(&router).await;
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// The same child, its sign-in refused (Relay, PRRT_kwDOSVBC787DY4uw).
    #[tokio::test(start_paused = true)]
    async fn a_refused_sign_in_on_a_child_without_a_connection_stream_releases_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.sign_in_refused.store(true, Ordering::SeqCst);
        sign_in(&router).await;
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// The same child, its removal answering an error after removing.
    #[tokio::test(start_paused = true)]
    async fn an_ambiguous_removal_on_a_child_without_a_connection_stream_releases_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        owner.remove_reports_ambiguous.store(true, Ordering::SeqCst);
        let removed = router.remove_connection(Request::new(key()), None).await;
        assert_eq!(removed.unwrap_err().code(), ErrorCode::CommitAmbiguous);
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// The same child, parked by an add whose catch-up failed (Relay,
    /// PRRT_kwDOSVBC787DY4rl): the next open still finds it.
    #[tokio::test(start_paused = true)]
    async fn a_connection_parked_by_an_add_whose_catch_up_failed_holds_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        // A read first, so the records are fresh and at rest before the add
        // (Relay, 4902508860): only the add's own ending can make them stale.
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1);
        fallback.fail_roots.store(true, Ordering::SeqCst);
        assert!(router.add_connection(add_request(), None).await.is_err());
        fallback.fail_roots.store(false, Ordering::SeqCst);

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished(), "the parked connection was missed");
        router
            .update_connection_credentials(credential_update(), None)
            .await
            .unwrap();
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// The same child, removed through the Router while a held decision's
    /// listing that read it parked is in flight (Redline,
    /// PRRT 4902090363): the stale listing does not outlive the removal.
    #[tokio::test(start_paused = true)]
    async fn a_removal_during_a_stale_listing_on_a_child_without_a_stream_releases_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.arm_listing(Listing::ReadThenGate);
        owner.announce();
        owner.listing_reached_gate().await;
        router
            .remove_connection(Request::new(key()), None)
            .await
            .unwrap();
        // Every later listing fails, so only the removal itself can stop the
        // stale snapshot from restoring the parked row.
        owner.listings_fail.store(true, Ordering::SeqCst);
        owner.release_listing();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// The same child, refused while its add's catch-up runs (Redline,
    /// PRRT 4902090366): the add's parked result does not outlive the
    /// refusal.
    #[tokio::test(start_paused = true)]
    async fn a_refusal_during_an_adds_catch_up_releases_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.refuse_during_roots.store(true, Ordering::SeqCst);
        let parked = router.add_connection(add_request(), None).await.unwrap();
        assert!(is_parked(&parked), "premise: the add returned parked");
        finish(open(&router, ADDRESS, None)).await;
        assert_eq!(fallback.served(), 1);
    }

    /// The same child, its connection removed through the Router.
    #[tokio::test(start_paused = true)]
    async fn a_removal_on_a_child_without_a_connection_stream_releases_the_open() {
        let owner = Owner::without_a_stream(AddOutcome::Park);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;

        router
            .remove_connection(Request::new(key()), None)
            .await
            .unwrap();
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    // Rule 1: the fast path, and what a slow child costs.

    /// With every recorded connection at rest and nothing published since
    /// the last listing, an anonymous-fallback read lists nothing.
    #[tokio::test(start_paused = true)]
    async fn with_the_records_at_rest_a_read_lists_nothing() {
        let owner = Owner::new(AddOutcome::Serve, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.add_connection(add_request(), None).await.unwrap();
        // The first read after the table changed lists the children once.
        router
            .stat(stat("held://public-bucket/x.usd"), None)
            .await
            .unwrap();
        let listings = owner.listings.load(Ordering::SeqCst);
        for _ in 0..3 {
            router
                .stat(stat("held://public-bucket/x.usd"), None)
                .await
                .unwrap();
        }
        assert_eq!(
            owner.listings.load(Ordering::SeqCst),
            listings,
            "a read that cannot need holding listed the children"
        );
    }

    /// A child whose listing never answers delays the decisions waiting on
    /// one listing by its bound, together, and no later decision (Relay,
    /// 4902195257 and 4902511099). The owner's connection is refused, so every
    /// decision has to list.
    #[tokio::test(start_paused = true)]
    async fn a_child_whose_listing_hangs_delays_one_shared_listing_only() {
        let owner = Owner::new(AddOutcome::Park, false);
        owner.update_out_of_band(Owner::refused());
        let wedged = Wedged::new();
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = RouterFactoryImpl
            .create_router(
                "router",
                &LayerConfig::new(),
                vec![
                    owner.clone() as LayerHandle,
                    wedged.clone() as LayerHandle,
                    fallback.clone() as LayerHandle,
                ],
                None,
            )
            .await
            .unwrap();
        let started = tokio::time::Instant::now();
        let opens: Vec<_> = (0..3).map(|_| open(&router, ADDRESS, None)).collect();
        quiesce().await;
        assert_eq!(
            wedged.calls.load(Ordering::SeqCst),
            1,
            "concurrent decisions each started a listing of their own"
        );
        for opening in opens {
            opening.await.unwrap().unwrap();
        }
        assert!(
            started.elapsed() <= super::super::CHILD_ROOT_QUERY_TIMEOUT + Duration::from_secs(1)
        );

        let listings = owner.listings.load(Ordering::SeqCst);
        let started = tokio::time::Instant::now();
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert!(
            owner.listings.load(Ordering::SeqCst) > listings,
            "premise: the later decision listed"
        );
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "a later decision waited on the wedged child again"
        );
        assert_eq!(fallback.served(), 4);
    }

    /// A child whose connection listing never answers.
    struct Wedged {
        calls: AtomicUsize,
    }

    impl Wedged {
        fn new() -> Arc<Self> {
            Arc::new(Self {
                calls: AtomicUsize::new(0),
            })
        }
    }

    #[async_trait]
    impl Layer for Wedged {
        fn name(&self) -> &str {
            "wedged"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("wedged", LayerType::Backend, true)
        }

        fn owned_targets(&self) -> Vec<String> {
            vec!["wedged".to_string()]
        }

        async fn list_address_roots(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            Ok((
                RootInfoSnapshot {
                    roots: Vec::new(),
                    updates: false,
                },
                None,
            ))
        }

        async fn list_connections(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            std::future::pending().await
        }
    }

    // Rule 4: the backstop.

    /// Connection removed × during the wait, on a healthy stream, with the
    /// listing its frame causes failing once (Relay, 4902195442): the
    /// backstop lists again once the child answers, with no further frame.
    #[tokio::test(start_paused = true)]
    async fn a_failed_listing_after_the_last_frame_is_retried_by_the_backstop() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished());

        owner.listings_fail.store(true, Ordering::SeqCst);
        owner.remove_out_of_band();
        quiesce().await;
        assert!(!opening.is_finished(), "premise: the listing failed");
        owner.listings_fail.store(false, Ordering::SeqCst);
        finish(opening).await;
        assert_eq!(fallback.served(), 1);
    }

    /// A child that lists two connections under one key (Relay, 4902195044):
    /// an identical listing is no change, so a read with nothing settling is
    /// answered after a bounded number of listings.
    #[tokio::test(start_paused = true)]
    async fn twin_rows_under_one_key_do_not_relist_forever() {
        let owner = Owner::new(AddOutcome::Park, false);
        owner.twin_rows.store(true, Ordering::SeqCst);
        owner.update_out_of_band(Owner::refused());
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        finish(open(&router, ADDRESS, None)).await;
        assert_eq!(fallback.served(), 1);
        assert!(owner.listings.load(Ordering::SeqCst) <= 3);
    }

    // Rule 5: a connection the Router first sees resumed.

    /// A child parked before the Router existed resumes through a forwarded
    /// credential update while the first decision's listing, read before it,
    /// is in flight, and announces no roots (Relay, 4902194819): the
    /// connection, first seen resumed, gets its catch-up and serves the open.
    #[tokio::test(start_paused = true)]
    async fn a_resume_forwarded_during_the_first_listing_serves_the_open() {
        let owner = Owner::already_parked();
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.arm_listing(Listing::ReadThenGate);
        let opening = open(&router, ADDRESS, None);
        owner.listing_reached_gate().await;
        router
            .update_connection_credentials(credential_update(), None)
            .await
            .unwrap();
        owner.release_listing();
        finish(opening).await;
        assert_eq!(owner.served(), 1, "the resumed connection served the open");
        assert_eq!(fallback.served(), 0);
    }

    /// A removal recorded while no listing is in flight leaves no tombstone,
    /// and the tombstones one leaves go when the last listing ends (Relay,
    /// 4902509995).
    #[tokio::test]
    async fn tombstones_live_only_while_a_listing_is_in_flight() {
        let owner = Owner::new(AddOutcome::Park, false) as LayerHandle;
        let settling = Settling::new(CancellationToken::new());
        settling.forget(&owner, "owner", &ConnectionId("a".to_string()));
        assert_eq!(settling.state.lock().rows.len(), 0);

        let reading = Reading::begin(&settling);
        settling.forget(&owner, "owner", &ConnectionId("b".to_string()));
        assert_eq!(settling.state.lock().rows.len(), 1);
        drop(reading);
        assert_eq!(settling.state.lock().rows.len(), 0);
    }

    /// A child whose first listing timed out, with a connection parked
    /// before the Router existed (Relay, 4902195442 and 4902642171): the
    /// timed-out listing is not complete, so later decisions keep listing,
    /// the child is read again once it answers, and its parked connection
    /// holds the next open, which the connection then serves.
    #[tokio::test(start_paused = true)]
    async fn a_child_whose_first_listing_timed_out_is_read_again() {
        let owner = Owner::already_parked();
        owner.hang_listings.store(true, Ordering::SeqCst);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1, "an unanswered child holds nothing");

        owner.hang_listings.store(false, Ordering::SeqCst);
        // Any read of the child begun while it hung ends by its bound.
        tokio::time::sleep(super::super::CHILD_ROOT_QUERY_TIMEOUT).await;
        // This decision reads the child in the background; it may be answered
        // before that lands, or held once it does.
        let second = open(&router, ADDRESS, None);
        quiesce().await;
        let third = open(&router, THIRD_ADDRESS, None);
        quiesce().await;
        assert!(!third.is_finished(), "the parked connection was never read");
        owner.resume_out_of_band(ROOT);
        finish(second).await;
        finish(third).await;
        assert!(
            owner
                .served_addresses
                .lock()
                .iter()
                .any(|served| served == THIRD_ADDRESS),
            "the held open was not served by the connection"
        );
    }

    // Round 7: waits bounded by the backstop and the Router's own listings.

    /// A listing's completion that never reaches its waiter, as a lost
    /// wake-up would: the decision's wait ends by its backstop deadline, it
    /// asks again, and it is answered.
    #[tokio::test(start_paused = true)]
    async fn a_lost_listing_wake_up_costs_one_backstop_interval() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        LOSE_NEXT_LISTING.with(|lose| lose.set(true));
        let started = tokio::time::Instant::now();
        finish(open(&router, ADDRESS, None)).await;
        assert!(
            !LOSE_NEXT_LISTING.with(std::cell::Cell::get),
            "premise: a listing's count was dropped"
        );
        assert!(
            started.elapsed() <= RETRY_BASE * 2,
            "a lost wake-up cost more than one backstop interval: {:?}",
            started.elapsed()
        );
        assert_eq!(fallback.served(), 1);
    }

    /// A connection a child parks on its own, quietly, after an empty
    /// listing, which a host then sees through the Router's own
    /// `list_connections` (Relay, 4902641830): that listing feeds the
    /// records, so the next open is held.
    #[tokio::test(start_paused = true)]
    async fn a_parked_connection_the_host_listed_through_the_router_holds_the_next_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        assert_eq!(fallback.served(), 1);

        owner.quiet.store(true, Ordering::SeqCst);
        owner.set_connection(Some(Owner::parked_connection()));
        let (snapshot, _) = router
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1, "premise: the host sees it");
        owner.quiet.store(false, Ordering::SeqCst);

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the listed parked connection was ignored"
        );
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// Two passes in one epoch, the second timing out (Relay, 4902641968):
    /// the incomplete pass clears the first's stamp, so later decisions list
    /// and probe the child, and find the connection it parked quietly.
    #[tokio::test(start_paused = true)]
    async fn an_incomplete_pass_leaves_the_records_stale() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.arm_listing(Listing::GateThenRead);
        let first = open(&router, ADDRESS, None);
        owner.listing_reached_gate().await;
        // Asks for a second pass while the first runs.
        let second = open(&router, ADDRESS, None);
        quiesce().await;
        owner.hang_listings.store(true, Ordering::SeqCst);
        owner.release_listing();
        finish(first).await;
        finish(second).await;
        assert_eq!(fallback.served(), 2);

        owner.hang_listings.store(false, Ordering::SeqCst);
        // Any read of the child begun while it hung ends by its bound.
        tokio::time::sleep(super::super::CHILD_ROOT_QUERY_TIMEOUT).await;
        owner.quiet.store(true, Ordering::SeqCst);
        owner.set_connection(Some(Owner::parked_connection()));
        owner.quiet.store(false, Ordering::SeqCst);
        // This decision lists, or probes the child; it may be answered before
        // the child's rows land, or held once they do.
        let third = open(&router, ADDRESS, None);
        quiesce().await;
        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the records kept an earlier pass's stamp"
        );
        owner.resume_out_of_band(ROOT);
        finish(third).await;
        finish(opening).await;
    }

    // Round 8: a decision's listing is fixed, and a caller's listing only
    // adds.

    /// A child whose every listing takes longer than the backstop's longest
    /// interval, with a refused connection keeping the records off the fast
    /// path (Relay, 4902765503): the decision waits for the listing it asked
    /// for, which no tick moves, and is answered.
    #[tokio::test(start_paused = true)]
    async fn a_child_slower_than_the_backstop_still_answers_the_read() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.quiet.store(true, Ordering::SeqCst);
        owner.set_connection(Some(Owner::refused()));
        owner.quiet.store(false, Ordering::SeqCst);
        *owner.listing_delay.lock() = RETRY_MAX + Duration::from_secs(1);

        let started = tokio::time::Instant::now();
        finish(open(&router, ADDRESS, None)).await;
        assert!(started.elapsed() < (RETRY_MAX + Duration::from_secs(1)) * 3);
        assert_eq!(fallback.served(), 1);
    }

    /// A caller's listing through the Router that the child filters, hiding
    /// a parked connection (Relay, 4902765162): it removes no record, so
    /// when the child's own listings then fail, the record still holds.
    #[tokio::test(start_paused = true)]
    async fn a_filtered_caller_listing_removes_no_record() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;

        owner.hide_next_listing.store(true, Ordering::SeqCst);
        let (snapshot, _) = router
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        assert!(
            snapshot.connections.is_empty(),
            "premise: the caller sees none"
        );
        owner.listings_fail.store(true, Ordering::SeqCst);

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the filtered listing removed the row"
        );
        owner.listings_fail.store(false, Ordering::SeqCst);
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// A caller's listing that a child filters, made while the records are
    /// stale (Relay, 4902765162): it does not make them fresh, so the next
    /// read lists the child and finds the connection it parked quietly.
    #[tokio::test(start_paused = true)]
    async fn a_filtered_caller_listing_does_not_make_the_records_fresh() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        // A root announcement publishes a table, so the records are stale.
        owner.announce();
        quiesce().await;
        owner.quiet.store(true, Ordering::SeqCst);
        owner.set_connection(Some(Owner::parked_connection()));
        owner.quiet.store(false, Ordering::SeqCst);

        owner.hide_next_listing.store(true, Ordering::SeqCst);
        router
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "a filtered listing made the records fresh"
        );
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// A caller's listing through the Router that fails part-way (Relay,
    /// 4902765808): the Router saw a failure, so the records go stale, and
    /// the next read lists the child and finds the connection it parked
    /// quietly.
    #[tokio::test(start_paused = true)]
    async fn a_failed_caller_listing_leaves_the_records_stale() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        router.stat(stat(ADDRESS), None).await.unwrap();
        owner.quiet.store(true, Ordering::SeqCst);
        owner.set_connection(Some(Owner::parked_connection()));
        owner.quiet.store(false, Ordering::SeqCst);

        owner.listings_fail.store(true, Ordering::SeqCst);
        assert!(
            router
                .list_connections(&Extensions::new(), None)
                .await
                .is_err(),
            "premise: the caller's listing fails"
        );
        owner.listings_fail.store(false, Ordering::SeqCst);

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the failed listing left the records fresh"
        );
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    /// A caller's listing that fails while a complete listing of the
    /// children is in flight (Relay, 4902917997): the complete pass began
    /// before the failure and stamps the epoch it began at, so the failure
    /// moves the epoch and the next open lists the children again rather
    /// than taking the fast path.
    #[tokio::test(start_paused = true)]
    async fn a_failed_caller_listing_outlasts_a_complete_listing_that_ran_alongside() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        owner.arm_listing(Listing::ReadThenGate);
        let cancel = CancellationToken::new();
        let first = open(&router, ADDRESS, Some(cancel.clone()));
        owner.listing_reached_gate().await;
        // The shared pass read no connection and keeps running on its own.
        cancel.cancel();
        assert_eq!(
            first.await.unwrap().unwrap_err().code(),
            ErrorCode::Cancelled
        );

        owner.quiet.store(true, Ordering::SeqCst);
        owner.set_connection(Some(Owner::parked_connection()));
        owner.quiet.store(false, Ordering::SeqCst);
        owner.listings_fail.store(true, Ordering::SeqCst);
        assert!(
            router
                .list_connections(&Extensions::new(), None)
                .await
                .is_err(),
            "premise: the caller's listing fails"
        );
        owner.listings_fail.store(false, Ordering::SeqCst);
        owner.release_listing();
        quiesce().await;

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the pass that ran alongside the failed listing made the records fresh"
        );
        assert_eq!(fallback.served(), 0);
        owner.resume_out_of_band(ROOT);
        finish(opening).await;
        assert_eq!(owner.served(), 1);
    }

    // Round 9: a route's description is held like the operation it guards.

    fn describe(router: &LayerHandle, address: &str) -> tokio::task::JoinHandle<Result<RootInfo>> {
        let router = router.clone();
        let address = Url::parse(address).unwrap();
        tokio::spawn(async move {
            router
                .root_info_for(&address, &Extensions::new(), None)
                .await
        })
    }

    /// `root_info_for` while a connection is parked (Redline, 4903169605):
    /// it waits like dispatch, and once the connection resumes it describes
    /// the connection's root, not the anonymous fallback's.
    #[tokio::test(start_paused = true)]
    async fn root_info_for_is_held_while_a_connection_is_parked() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let describing = describe(&router, ADDRESS);
        quiesce().await;
        assert!(!describing.is_finished(), "root_info_for was not held");

        owner.resume_out_of_band(ROOT);
        let info = tokio::time::timeout(Duration::from_secs(60), describing)
            .await
            .expect("the held description was never released")
            .unwrap()
            .unwrap();
        assert_eq!(info.root.as_str(), ROOT);
        assert!(!ovstorage_layer::is_anonymous_scheme_fallback_root(&info));
    }

    /// A parked connection that a credential update resumes as anonymous, with
    /// its roots discovered only before the update returns, holds the open
    /// for the whole update: the row it lists meanwhile (anonymous, no
    /// addresses) is neither parked nor publishing.
    #[tokio::test(start_paused = true)]
    async fn a_credential_update_that_resumes_a_parked_connection_as_anonymous_holds_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        owner.anonymous_update.store(true, Ordering::SeqCst);
        let updating = {
            let router = router.clone();
            tokio::spawn(async move {
                router
                    .update_connection_credentials(credential_update(), None)
                    .await
            })
        };
        owner.update_entered.acquire().await.unwrap().forget();

        let opening = open(&router, ADDRESS, None);
        quiesce().await;
        assert!(
            !opening.is_finished(),
            "the open was released while the update discovered roots"
        );
        assert_eq!(fallback.served(), 0);

        owner.update_gate.add_permits(1);
        let resumed = updating.await.unwrap().unwrap();
        assert_eq!(resumed.auth_state, ConnectionAuthState::Anonymous);
        assert_eq!(resumed.current_addresses, vec![Url::parse(ROOT).unwrap()]);
        finish(opening).await;
        assert_eq!(owner.served(), 1, "the resumed connection served the open");
        assert_eq!(fallback.served(), 0);
    }

    /// A held decision that finds nothing settling routes by the table in
    /// force at that moment. A root published just before the check, whose
    /// table has not been announced yet, serves the open rather than the
    /// fallback the decision first found.
    #[tokio::test(start_paused = true)]
    async fn a_root_published_just_before_the_settled_check_serves_the_open() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = Arc::new(
            Router::new(
                "router",
                vec![
                    owner.clone() as LayerHandle,
                    fallback.clone() as LayerHandle,
                ],
                None,
            )
            .await
            .unwrap(),
        );
        let handle = router.clone() as LayerHandle;
        park(&handle).await;
        // The resumed root cannot be published by a catch-up, so the
        // connection stays unpublished until the table below is installed.
        fallback.fail_roots.store(true, Ordering::SeqCst);
        owner.resume(ROOT);
        let opening = open(&handle, ADDRESS, None);
        quiesce().await;
        assert!(!opening.is_finished(), "premise: the open is held");

        // Installed the way `rebuild` installs a table, between the swap and
        // its announcement.
        let installing = router.clone();
        let (owner_child, fallback_child) = (
            owner.clone() as LayerHandle,
            fallback.clone() as LayerHandle,
        );
        let fallback_root = fallback.root();
        BEFORE_SETTLED_CHECK.with(|hook| {
            hook.set(Some(Box::new(move || {
                *installing.state.routes.write() = RouteTable::build(vec![
                    (root_info(ROOT, "owner"), owner_child),
                    (fallback_root, fallback_child),
                ]);
            })));
        });
        finish(opening).await;
        assert_eq!(owner.served(), 1, "the published root served the open");
        assert_eq!(fallback.served(), 0);
    }

    /// The two lookups' freshness while a connection settles:
    /// `root_info_for` is held, so its answer is current, and
    /// `root_info_for_cached` never waits, so its answer may not be current: it
    /// is the fallback's root from the table as published. Fails if the async
    /// lookup stops being held or the synchronous one starts waiting or
    /// declining.
    #[tokio::test(start_paused = true)]
    async fn while_a_connection_settles_root_info_for_is_held_and_the_cached_lookup_answers_the_published_table()
     {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let address = Url::parse(ADDRESS).unwrap();

        let describing = describe(&router, ADDRESS);
        quiesce().await;
        assert!(!describing.is_finished(), "root_info_for was not held");
        let published = router
            .root_info_for_cached(&address, &Extensions::new())
            .expect("the cached lookup declined")
            .expect("the cached lookup failed");
        assert!(ovstorage_layer::is_anonymous_scheme_fallback_root(
            &published
        ));

        owner.resume_out_of_band(ROOT);
        let current = tokio::time::timeout(Duration::from_secs(60), describing)
            .await
            .expect("the held lookup was never released")
            .unwrap()
            .unwrap();
        assert_eq!(current.root.as_str(), ROOT);
    }

    /// A read whose only route is the anonymous fallback, issued with no
    /// cancellation token while a connection's server never answers (the
    /// connection parks as `BackendUnreachable` and nothing resumes it): the
    /// hold has no time bound of its own. The read is still held a day later,
    /// and the host removing the connection releases it to the fallback. The
    /// caller's cancellation is the other bound
    /// (`a_held_open_whose_operation_is_cancelled_ends_cancelled`).
    #[tokio::test(start_paused = true)]
    async fn a_read_while_a_connections_server_never_answers_is_held_until_the_host_removes_it() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let opening = open(&router, ADDRESS, None);
        tokio::time::sleep(Duration::from_secs(24 * 60 * 60)).await;
        assert!(
            !opening.is_finished(),
            "the read was answered while the connection stayed unreachable"
        );
        assert_eq!(fallback.served(), 0);

        router
            .remove_connection(Request::new(key()), None)
            .await
            .unwrap();
        opening.await.unwrap().unwrap();
        assert_eq!(
            fallback.served(),
            1,
            "the removal released the read to the fallback"
        );
    }

    /// An alias delegating a connection operation looks the connection up
    /// with the no-wait lookup: a lookup held for a parked connection could
    /// be waiting for that very operation. The alias's source and its target
    /// are both routed only by the anonymous fallback, so the walk's probe
    /// and the terminal lookup would each be held; the target has no
    /// connection, and the operation answers so at once.
    #[tokio::test(start_paused = true)]
    async fn an_alias_delegating_a_connection_operation_is_not_held() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let alias = alias_over(&router, "alias", "held://alias-mount/", ROOT).await;
        let id = alias_rule_id(&alias, "alias").await;

        let answer = delegate(&alias, "alias", id).await;
        assert_eq!(answer.unwrap_err().code(), ErrorCode::PreconditionFailed);
    }

    /// The same delegation through two aliases: the inner alias's precedence
    /// probe of the outer alias's target, an address only the anonymous
    /// fallback routes, is made with the no-wait lookup too, so the outer
    /// alias reaches the published root the inner alias maps it to.
    #[tokio::test(start_paused = true)]
    async fn a_delegation_through_stacked_aliases_is_not_held() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let inner = alias_over(&router, "inner", ROOT, OTHER_ROOT).await;
        let outer = alias_over(&inner, "outer", "alias://mount/", ROOT).await;
        let id = alias_rule_id(&outer, "outer").await;

        let answer = delegate(&outer, "outer", id).await;
        let error = answer.unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        assert!(
            error.message().contains("static route"),
            "the delegation did not reach the inner alias's published target: {error}"
        );
    }

    /// `current_access_token` through `alias` for its rule `id`, failing the
    /// test if it waits.
    async fn delegate(alias: &LayerHandle, target: &str, id: ConnectionId) -> Result<AccessToken> {
        tokio::time::timeout(
            Duration::from_secs(60),
            alias.current_access_token(
                Request::new(ConnectionKey {
                    target: target.to_string(),
                    id,
                }),
                None,
            ),
        )
        .await
        .expect("the delegation waited for the parked connection")
    }

    /// An alias whose precedence probe is held ends cancelled when its
    /// caller cancels, rather than taking the cancelled probe as an
    /// uncovered hop and dispatching the rewritten address.
    #[tokio::test(start_paused = true)]
    async fn an_alias_probe_cancelled_during_the_hold_ends_the_operation_cancelled() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        park(&router).await;
        let alias = alias_over(&router, "alias", "held://alias-mount/", OTHER_ROOT).await;
        let cancel = CancellationToken::new();
        let opening = open(&alias, "held://alias-mount/scene.usd", Some(cancel.clone()));
        quiesce().await;
        assert!(!opening.is_finished(), "premise: the probe is held");

        cancel.cancel();
        let error = opening.await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert_eq!(owner.served(), 0, "the rewritten address was dispatched");
        assert_eq!(fallback.served(), 0);
    }

    async fn alias_over(inner: &LayerHandle, name: &str, from: &str, to: &str) -> LayerHandle {
        crate::AliasWrapperFactory::with_rules(crate::AliasRules {
            aliases: vec![(Url::parse(from).unwrap(), Url::parse(to).unwrap())],
        })
        .create_wrapper(name, &LayerConfig::new(), inner.clone(), None)
        .await
        .unwrap()
    }

    /// The id of the rule the alias named `name`, built by [`alias_over`],
    /// lists.
    async fn alias_rule_id(alias: &LayerHandle, name: &str) -> ConnectionId {
        alias
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap()
            .0
            .connections
            .into_iter()
            .find(|connection| connection.owning_target.as_deref() == Some(name))
            .expect("the alias lists its rule")
            .id
    }

    /// `root_info_for` during a slow add: it describes the root the add
    /// publishes.
    #[tokio::test(start_paused = true)]
    async fn root_info_for_issued_during_a_slow_add_describes_that_connection() {
        let owner = Owner::new(AddOutcome::Serve, true);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        let adding = {
            let router = router.clone();
            tokio::spawn(async move { router.add_connection(add_request(), None).await })
        };
        owner.add_entered.acquire().await.unwrap().forget();

        let describing = describe(&router, ADDRESS);
        quiesce().await;
        assert!(
            !describing.is_finished(),
            "root_info_for did not wait for the add"
        );

        owner.add_gate.add_permits(1);
        adding.await.unwrap().unwrap();
        let info = describing.await.unwrap().unwrap();
        assert_eq!(info.root.as_str(), ROOT);
    }

    /// `root_info_for` with nothing settling is answered by the fallback at
    /// once, and a cancelled one ends cancelled.
    #[tokio::test(start_paused = true)]
    async fn root_info_for_with_nothing_settling_answers_at_once_and_a_held_one_can_be_cancelled() {
        let owner = Owner::new(AddOutcome::Park, false);
        let fallback = Fallback::new(SCHEME_FALLBACK_ANONYMOUS);
        let router = graph(&owner, &fallback).await;
        let info = describe(&router, ADDRESS).await.unwrap().unwrap();
        assert!(ovstorage_layer::is_anonymous_scheme_fallback_root(&info));

        park(&router).await;
        let cancel = CancellationToken::new();
        let describing = {
            let router = router.clone();
            let cancel = cancel.clone();
            tokio::spawn(async move {
                router
                    .root_info_for(
                        &Url::parse(ADDRESS).unwrap(),
                        &Extensions::new(),
                        Some(cancel),
                    )
                    .await
            })
        };
        quiesce().await;
        assert!(!describing.is_finished());
        cancel.cancel();
        assert_eq!(
            describing.await.unwrap().unwrap_err().code(),
            ErrorCode::Cancelled
        );
    }
}
