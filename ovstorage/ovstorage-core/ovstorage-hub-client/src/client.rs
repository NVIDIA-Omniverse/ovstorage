// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The connect-only hub cache-aside client.
//!
//! One [`HubCacheClient`] owns at most one TCP connection to the hub. The
//! connection is dialled lazily by the first operation, handshaked before it
//! is usable, and then shared by every subsequent operation. A background
//! task owns the socket: callers hand it a request over an unbounded
//! channel and wait on a oneshot for the matching response, because the hub
//! answers out of order and correlates only by `request_id`.
//!
//! Handles returned by the open operations hold hub leases. Every lease is
//! released exactly once: explicitly through
//! [`ReadHandle::close`]/[`WriteHandle::commit`]/[`WriteHandle::abort`], or
//! implicitly by `Drop`, which enqueues a fire-and-forget release. A dropped
//! write handle sends `Remove`, never `Close`, so an uncommitted write is
//! never implicitly committed.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;

use tokio::net::TcpStream;
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::Instant;
use tracing::debug;

use crate::proto;
use crate::proto::request_params::Params as WireParams;
use crate::proto::response_result::Result as WireResult;
use crate::types::{HubClientConfig, HubError, HubResultCode, ReadOpen, WriteOpen};
use crate::wire::{read_frame, write_frame};

/// The cache-aside protocol revision this client is written against. The
/// hub's contract keeps the number constant unless the protocol changes, so
/// a hub advertising any other revision fails the handshake.
const SUPPORTED_CACHE_ASIDE_VERSION: u32 = 1;

/// The most unanswered requests one connection may hold before the client
/// presumes the hub wedged and tears the connection down. Far above any
/// healthy in-flight count; a backstop, not a throttle.
const MAX_PENDING_REQUESTS: usize = 4096;

/// How many ended connections a client keeps open while each carries a
/// `Remove` the hub has neither answered nor closed the connection on,
/// before it dials no further connection. Such a connection is held so the
/// removal's sender can learn when the hub is done with it (see
/// [`SubmittedRemove::settled`]); a hub that keeps leaving them open would
/// otherwise cost one socket and one task per reconnect. One is enough: a
/// hub that has not finished with an earlier connection is not answering,
/// and while it holds one the cache is bypassed rather than dialled again.
const MAX_SETTLING_CONNECTIONS: usize = 1;

/// A hub client bound to one endpoint.
///
/// Construction performs no I/O. The client is cheap to clone — a clone
/// shares the same connection, the same request-id sequence and the same
/// cooldown state — so callers pass it around by value rather than wrapping
/// it in another `Arc`.
#[derive(Clone)]
pub struct HubCacheClient {
    shared: Arc<Shared>,
}

impl HubCacheClient {
    /// Creates a client for `config` without contacting the hub. The first
    /// operation dials.
    pub fn new(config: HubClientConfig) -> Self {
        Self {
            shared: Arc::new(Shared {
                client_uuid: uuid::Uuid::new_v4().to_string(),
                config,
                next_request_id: Arc::new(AtomicU64::new(1)),
                inflight: Arc::new(Inflight::default()),
                slot: Mutex::new(Slot::default()),
                dial: tokio::sync::Mutex::new(()),
                losses: watch::Sender::new(0),
                settling_connections: Arc::default(),
                connection_tasks: Arc::default(),
            }),
        }
    }

    /// The settings this client was built with.
    pub fn config(&self) -> &HubClientConfig {
        &self.shared.config
    }

    /// Opens `key` for reading.
    ///
    /// `provider` is diagnostic only — the hub discards it. `extension`
    /// participates in the cached file's name but not in its identity, so
    /// reading a key with an extension other than the one it was written
    /// with succeeds and yields a path that does not exist; callers check
    /// the path before trusting it.
    pub async fn open_for_read(
        &self,
        key: &str,
        provider: &str,
        extension: &str,
    ) -> Result<ReadOpen, HubError> {
        let conn = self.shared.connection().await?;
        let params = WireParams::CacheAsideOpenForRead(proto::CacheAsideOpenForReadParams {
            key: key.to_string(),
            provider: provider.to_string(),
            extension: extension.to_string(),
        });
        let result = call(
            &conn,
            self.shared.config.timeout,
            params,
            LateRelease::Close,
        )
        .await?;
        let WireResult::CacheAsideOpenForRead(result) = result else {
            return Err(HubError::protocol(format!(
                "open-for-read answered with {}",
                result_name(&result)
            )));
        };
        match HubResultCode::from_wire(result.result_code) {
            HubResultCode::Success => {
                let (path, handle) = opened(&conn, result.local_file, result.handle, false)?;
                Ok(ReadOpen::Opened(ReadHandle {
                    shared: self.shared.clone(),
                    generation: conn.generation,
                    handle,
                    path,
                    released: false,
                }))
            }
            HubResultCode::NotFound => Ok(ReadOpen::NotCached),
            HubResultCode::PendingWrite => Ok(ReadOpen::PendingWrite),
            code => Err(HubError::Hub(code)),
        }
    }

    /// Opens `key` for writing, reserving it at `size` bytes.
    ///
    /// Hub keys are write-once: a key another client already stored comes
    /// back as [`WriteOpen::AlreadyExists`], which is the benign answer to a
    /// redundant fill rather than a failure.
    pub async fn open_for_write(
        &self,
        key: &str,
        provider: &str,
        extension: &str,
        size: u64,
    ) -> Result<WriteOpen, HubError> {
        let conn = self.shared.connection().await?;
        let params = WireParams::CacheAsideOpenForWrite(proto::CacheAsideOpenForWriteParams {
            key: key.to_string(),
            provider: provider.to_string(),
            extension: extension.to_string(),
            size,
        });
        let result = call(
            &conn,
            self.shared.config.timeout,
            params,
            LateRelease::Remove,
        )
        .await?;
        let WireResult::CacheAsideOpenForWrite(result) = result else {
            return Err(HubError::protocol(format!(
                "open-for-write answered with {}",
                result_name(&result)
            )));
        };
        match HubResultCode::from_wire(result.result_code) {
            HubResultCode::Success => {
                let (path, handle) = opened(&conn, result.local_file, result.handle, true)?;
                Ok(WriteOpen::Opened(WriteHandle {
                    shared: self.shared.clone(),
                    generation: conn.generation,
                    handle,
                    path,
                    released: false,
                }))
            }
            HubResultCode::AlreadyExists => Ok(WriteOpen::AlreadyExists),
            HubResultCode::PendingWrite => Ok(WriteOpen::PendingWrite),
            HubResultCode::TooLarge => Ok(WriteOpen::TooLarge),
            code => Err(HubError::Hub(code)),
        }
    }

    /// A receiver whose value counts the connections this client has lost,
    /// changing each time a live connection ends.
    ///
    /// The hub drops every lease a connection held when it ends, so a
    /// [`ReadHandle`] from a lost connection no longer pins its entry (see
    /// [`ReadHandle::is_live`]). A caller that must keep entries pinned
    /// watches this and opens them again. The sender lives as long as the
    /// client's shared state, so `changed` fails once every clone and handle
    /// is gone.
    pub fn connection_losses(&self) -> watch::Receiver<u64> {
        self.shared.losses.subscribe()
    }

    /// Dials the hub now unless a connection is live, even during the
    /// cooldown that follows a lost connection.
    ///
    /// The cooldown spares ordinary operations a dial each while the hub is
    /// down. A caller re-acquiring leases its lost connection dropped cannot
    /// wait it out: every moment without them is one in which the hub may
    /// evict the entries. A dial that fails starts a fresh cooldown, as any
    /// failed dial does.
    pub async fn reconnect(&self) -> Result<(), HubError> {
        let _dialing = self.shared.dial.lock().await;
        {
            let mut slot = lock(&self.shared.slot);
            if slot.conn.is_some() {
                return Ok(());
            }
            slot.cooldown_until = None;
        }
        match self.shared.dial_and_handshake().await {
            Ok(_) => Ok(()),
            Err(err) => {
                self.shared.enter_cooldown();
                Err(err)
            }
        }
    }

    /// Whether the client currently knows it cannot serve: no connection is
    /// installed and the last failure's cooldown is still running.
    ///
    /// Costs one mutex acquisition and no I/O. A fresh client — never
    /// dialled — reports available, so the first operation still dials;
    /// during a cooldown, callers can skip work they would only have been
    /// doing for the hub's sake instead of paying for it and then being
    /// told the same thing by the fail-fast dial.
    pub fn unavailable(&self) -> bool {
        let slot = lock(&self.shared.slot);
        slot.conn.is_none()
            && slot
                .cooldown_until
                .is_some_and(|until| Instant::now() < until)
    }

    /// The number of requests this client has submitted and not yet
    /// retired, including releases enqueued by dropped handles.
    ///
    /// Handle-leak accounting reads this: a client with no live handles and
    /// no outstanding calls settles at zero.
    pub fn pending_ops(&self) -> usize {
        self.shared.inflight.count.load(Ordering::Acquire)
    }

    /// Waits until [`HubCacheClient::pending_ops`] reaches zero.
    ///
    /// A handle released by `Drop` is enqueued rather than awaited, so tests
    /// and shutdown paths use this to observe the release before they assert
    /// on the hub's state.
    pub async fn quiesce(&self) {
        loop {
            let notified = self.shared.inflight.idle.notified();
            tokio::pin!(notified);
            // Register before the count check so a release that completes in
            // between still wakes this waiter.
            notified.as_mut().enable();
            if self.pending_ops() == 0 {
                return;
            }
            notified.await;
        }
    }
}

impl std::fmt::Debug for HubCacheClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HubCacheClient")
            .field("endpoint", &self.shared.config.endpoint)
            .finish()
    }
}

/// A read lease on a cached entry.
///
/// The hub keeps the entry alive while the lease is held. Dropping the
/// handle enqueues a fire-and-forget `Close`; [`ReadHandle::close`] sends the
/// same release and waits for the hub to acknowledge it.
pub struct ReadHandle {
    shared: Arc<Shared>,
    generation: u64,
    handle: u64,
    path: PathBuf,
    released: bool,
}

impl ReadHandle {
    /// The local file the hub cached this entry in.
    ///
    /// The path is not guaranteed to exist: an entry stored under one
    /// extension and opened under another resolves to a name the hub never
    /// wrote.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Releases this lease and asks the hub to remove its cached entry.
    ///
    /// Removal collects only the last holder's entry. If another reader
    /// holds it, the hub closes this lease and preserves the entry without
    /// scheduling a later deletion. Success acknowledges the RPC, not eviction.
    /// Errors or cancellation retain Drop cleanup, which closes any lease
    /// the hub still holds without retrying removal.
    pub async fn remove(self) -> Result<(), HubError> {
        self.submit_remove()?.outcome().await
    }

    /// Sends the `Remove` [`ReadHandle::remove`] sends and returns it in
    /// flight, so a caller can learn both its answer and when the hub is done
    /// with it (see [`SubmittedRemove::settled`]).
    ///
    /// # Errors
    ///
    /// Fails without sending anything when the connection that leased the
    /// entry has ended.
    pub fn submit_remove(self) -> Result<SubmittedRemove, HubError> {
        let Some(conn) = self.shared.connection_for(self.generation) else {
            return Err(HubError::unavailable(
                "the connection that leased this entry ended before removal",
            ));
        };
        let request_id = conn.next_id();
        let (settled_tx, settled) = watch::channel(false);
        // Withdraws the claim again if the request is not sent after all.
        let claim = SettlementClaim {
            conn: Arc::downgrade(&conn),
            request_id,
        };
        let response = submit_call(
            &conn,
            request_id,
            self.shared.config.timeout,
            WireParams::CacheAsideRemove(proto::CacheAsideRemoveParams {
                handle: self.handle,
            }),
            LateRelease::None,
            Some(settled_tx),
        )?;
        Ok(SubmittedRemove {
            handle: Some(self),
            response,
            outcome: None,
            settled,
            _claim: claim,
        })
    }

    /// Whether the hub still holds this lease: the connection that opened it
    /// is the live one. A lost connection takes its leases with it, so once
    /// this is false the entry is no longer pinned, and only opening the key
    /// again pins it (see [`HubCacheClient::connection_losses`]).
    pub fn is_live(&self) -> bool {
        self.shared.connection_for(self.generation).is_some()
    }

    /// Releases the lease and waits for the hub's acknowledgement.
    ///
    /// A handle whose connection has been replaced has nothing to release —
    /// the hub drops a connection's leases when that connection ends — so
    /// that case succeeds without a round trip.
    pub async fn close(mut self) -> Result<(), HubError> {
        self.released = true;
        let Some(conn) = self.shared.connection_for(self.generation) else {
            return Ok(());
        };
        release_call(
            &conn,
            self.shared.config.timeout,
            WireParams::CacheAsideClose(proto::CacheAsideCloseParams {
                handle: self.handle,
            }),
        )
        .await
    }
}

/// A `Remove` sent for a read lease.
///
/// Its answer can come back without the hub having finished with it: a
/// response that misses the client's deadline, or a connection the client
/// tears down, fails the request locally while the hub may still hold the
/// frame and act on it later. [`SubmittedRemove::settled`] waits for what
/// ends that: the hub's answer, even one that arrives after the client gave
/// up on the connection, or the hub's end of that connection closing.
///
/// While one waits, the client keeps the ended connection open to hear
/// either, and dials no further connection once
/// `MAX_SETTLING_CONNECTIONS` such connections are held. Dropping the
/// `SubmittedRemove` gives that up.
///
/// The client can lose the means to hear either: the socket fails without
/// the hub having closed it, or the connection's task is lost with its
/// runtime. The removal then stays unsettled for good
/// ([`Settlement::Unknown`]), and the connection is no longer held for it.
pub struct SubmittedRemove {
    /// Released once the hub acknowledges the removal; otherwise its drop
    /// gives the lease back as any unreleased handle does.
    handle: Option<ReadHandle>,
    response: oneshot::Receiver<Result<Delivered, HubError>>,
    /// The answer, once [`SubmittedRemove::outcome`] has received it.
    outcome: Option<Result<(), HubError>>,
    /// `true` once the hub is done with the request. Its sender dropped
    /// without that means the client can no longer learn it.
    settled: watch::Receiver<bool>,
    /// Keeps the request's connection open after it ends, until the request
    /// settles or this drops.
    _claim: SettlementClaim,
}

/// A removal's interest in when the hub is done with it, registered with
/// its connection. Dropping it withdraws the interest.
struct SettlementClaim {
    conn: Weak<Connection>,
    request_id: u64,
}

impl Drop for SettlementClaim {
    fn drop(&mut self) {
        if let Some(conn) = self.conn.upgrade() {
            conn.settling
                .send_if_modified(|settling| settling.remove(&self.request_id).is_some());
        }
    }
}

impl SubmittedRemove {
    /// The removal's answer, as [`ReadHandle::remove`] reports it: success
    /// acknowledges the RPC, not eviction. Cancel-safe: a caller that stops
    /// waiting may ask again, and the answer is kept once received.
    ///
    /// # Errors
    ///
    /// The hub's refusal, a connection that ended first, or the client's
    /// deadline.
    pub async fn outcome(&mut self) -> Result<(), HubError> {
        if let Some(outcome) = &self.outcome {
            return outcome.clone();
        }
        let outcome = match (&mut self.response).await {
            Ok(Ok(delivered)) => release_outcome(delivered.take()),
            Ok(Err(error)) => Err(error),
            Err(_) => Err(HubError::unavailable(
                "the hub connection closed before the response arrived",
            )),
        };
        if outcome.is_ok()
            && let Some(handle) = self.handle.as_mut()
        {
            handle.released = true;
        }
        self.outcome = Some(outcome.clone());
        outcome
    }

    /// Waits until the hub is done with this removal: it answered, or it
    /// closed the connection the request travelled on. A connection the
    /// client gives up on is half-closed and read until one of those
    /// happens, since a hub may still process a frame it already holds.
    /// Never returns while a hub that holds the frame stays open but silent.
    ///
    /// Only those two events settle a removal. A response the client cannot
    /// decode does not: the client stops decoding and reads on for the hub's
    /// close. When the client can no longer hear the hub at all, this
    /// returns [`Settlement::Unknown`] and the hub may still act on the
    /// request.
    pub async fn settled(mut self) -> Settlement {
        // Anything but an unavailable answer is the hub's own response.
        if !matches!(self.outcome().await, Err(HubError::Unavailable(_))) {
            return Settlement::HubDone;
        }
        match self.settled.wait_for(|settled| *settled).await {
            Ok(_) => Settlement::HubDone,
            Err(_) => Settlement::Unknown,
        }
    }
}

/// What [`SubmittedRemove::settled`] learned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
pub enum Settlement {
    /// The hub answered the removal or closed the connection it travelled
    /// on, so it will not act on the request later.
    HubDone,
    /// The client lost the means to learn when the hub is done with the
    /// removal. The hub may still act on it at any time.
    Unknown,
}

impl Drop for ReadHandle {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.shared.enqueue_release(
            self.generation,
            WireParams::CacheAsideClose(proto::CacheAsideCloseParams {
                handle: self.handle,
            }),
        );
    }
}

impl std::fmt::Debug for ReadHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReadHandle")
            .field("handle", &self.handle)
            .field("path", &self.path)
            .finish()
    }
}

/// A write lease on a reserved entry.
///
/// The caller writes the bytes into [`WriteHandle::path`] and then commits.
/// `Close` is the hub's "writing complete" signal, so it is sent only by
/// [`WriteHandle::commit`]; [`WriteHandle::abort`] and `Drop` send `Remove`,
/// which keeps a half-written entry out of the cache.
pub struct WriteHandle {
    shared: Arc<Shared>,
    generation: u64,
    handle: u64,
    path: PathBuf,
    released: bool,
}

impl WriteHandle {
    /// The local file to write the entry's bytes into.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Publishes the entry and waits for the hub's acknowledgement.
    ///
    /// A handle whose connection has been replaced fails: the hub discarded
    /// the reservation when the connection ended, so the entry is not in the
    /// cache and the caller must not believe it is.
    ///
    /// A commit the hub refuses is followed by a best-effort remove: hub
    /// keys are write-once, so a reservation nothing can publish is only
    /// ever in the way. Against the real hub the remove cannot land — a
    /// close consumes the handle before it is attempted, so a failed close
    /// orphans the reservation hub-side (pending until the hub restarts) and
    /// the remove answers handle-not-found. It is sent anyway because it is
    /// harmless there and reclaims the reservation on any implementation
    /// that keeps the handle alive across a refused close.
    pub async fn commit(mut self) -> Result<(), HubError> {
        self.released = true;
        let Some(conn) = self.shared.connection_for(self.generation) else {
            return Err(HubError::unavailable(
                "the connection that reserved this entry ended before the write was committed",
            ));
        };
        let outcome = release_call(
            &conn,
            self.shared.config.timeout,
            WireParams::CacheAsideClose(proto::CacheAsideCloseParams {
                handle: self.handle,
            }),
        )
        .await;
        if outcome.is_err() {
            conn.submit_release(WireParams::CacheAsideRemove(
                proto::CacheAsideRemoveParams {
                    handle: self.handle,
                },
            ));
        }
        outcome
    }

    /// Discards the entry. Failures are not actionable — the connection
    /// ending discards the entry too — so the outcome is not reported.
    pub async fn abort(mut self) {
        self.released = true;
        let Some(conn) = self.shared.connection_for(self.generation) else {
            return;
        };
        let params = WireParams::CacheAsideRemove(proto::CacheAsideRemoveParams {
            handle: self.handle,
        });
        if let Err(err) = release_call(&conn, self.shared.config.timeout, params).await {
            debug!(handle = self.handle, %err, "aborting a hub write handle failed");
        }
    }
}

impl Drop for WriteHandle {
    fn drop(&mut self) {
        if self.released {
            return;
        }
        self.shared.enqueue_release(
            self.generation,
            WireParams::CacheAsideRemove(proto::CacheAsideRemoveParams {
                handle: self.handle,
            }),
        );
    }
}

impl std::fmt::Debug for WriteHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WriteHandle")
            .field("handle", &self.handle)
            .field("path", &self.path)
            .finish()
    }
}

/// Validates the local file and handle a successful open must carry.
///
/// A success that carries a handle but no path leaves a lease the caller
/// cannot use, so the lease is released before the protocol violation is
/// reported.
fn opened(
    conn: &Connection,
    local_file: Option<String>,
    handle: Option<u64>,
    write: bool,
) -> Result<(PathBuf, u64), HubError> {
    match (local_file, handle) {
        (Some(path), Some(handle)) => Ok((PathBuf::from(path), handle)),
        (_, handle) => {
            if let Some(handle) = handle {
                conn.submit_release(release_params(handle, write));
            }
            Err(HubError::protocol(
                "the hub answered an open with success but no local file",
            ))
        }
    }
}

// ---------------------------------------------------------------------------
// Shared client state
// ---------------------------------------------------------------------------

/// State every clone of a [`HubCacheClient`] shares.
struct Shared {
    config: HubClientConfig,
    client_uuid: String,
    /// Request ids are unique across the client's whole lifetime, so a frame
    /// from a previous connection can never collide with a live request.
    next_request_id: Arc<AtomicU64>,
    inflight: Arc<Inflight>,
    /// Never held across an await point.
    slot: Mutex<Slot>,
    /// Serialises dialling so a burst of concurrent first operations opens
    /// one connection rather than one each.
    dial: tokio::sync::Mutex<()>,
    /// How many live connections have ended; see
    /// [`HubCacheClient::connection_losses`].
    losses: watch::Sender<u64>,
    /// How many ended connections are held open for a removal's settlement;
    /// bounded by `MAX_SETTLING_CONNECTIONS`.
    settling_connections: Arc<AtomicUsize>,
    /// How many connection tasks are running, each owning its socket.
    connection_tasks: Arc<AtomicUsize>,
}

/// The current connection, or the cooldown that has to expire first.
#[derive(Default)]
struct Slot {
    conn: Option<Arc<Connection>>,
    cooldown_until: Option<Instant>,
    generation: u64,
}

impl Shared {
    /// Returns the live connection, dialling and handshaking one if needed.
    async fn connection(self: &Arc<Self>) -> Result<Arc<Connection>, HubError> {
        if let Some(conn) = self.live_connection()? {
            return Ok(conn);
        }
        let _dialing = self.dial.lock().await;
        if let Some(conn) = self.live_connection()? {
            return Ok(conn);
        }
        match self.dial_and_handshake().await {
            Ok(conn) => Ok(conn),
            Err(err) => {
                self.enter_cooldown();
                Err(err)
            }
        }
    }

    /// The connection if one is up, `None` if a dial is needed, and an error
    /// while the post-failure cooldown is still running.
    fn live_connection(&self) -> Result<Option<Arc<Connection>>, HubError> {
        let mut slot = lock(&self.slot);
        if let Some(conn) = &slot.conn {
            return Ok(Some(conn.clone()));
        }
        if let Some(until) = slot.cooldown_until {
            if Instant::now() < until {
                return Err(HubError::unavailable(format!(
                    "the hub at {} is in its reconnect cooldown",
                    self.config.endpoint
                )));
            }
            slot.cooldown_until = None;
        }
        Ok(None)
    }

    async fn dial_and_handshake(self: &Arc<Self>) -> Result<Arc<Connection>, HubError> {
        let endpoint = self.config.endpoint.clone();
        // The bound is on sockets, so it is never met by giving up on a
        // removal that has not settled: the client dials no more until the
        // hub finishes with one of the connections it holds. A connection
        // is counted here before its slot is vacated (see `run_connection`),
        // and this runs only once the slot is seen vacant, so no dial slips
        // in between an ended connection and its count.
        if self.settling_connections.load(Ordering::Acquire) >= MAX_SETTLING_CONNECTIONS {
            return Err(HubError::unavailable(format!(
                "the hub at {endpoint} has not finished with an earlier connection \
                 that carries an unsettled removal"
            )));
        }
        let mut stream = tokio::time::timeout(self.config.timeout, TcpStream::connect(&endpoint))
            .await
            .map_err(|_| {
                HubError::unavailable(format!("dialling the hub at {endpoint} hit the deadline"))
            })?
            .map_err(|err| {
                HubError::unavailable(format!("dialling the hub at {endpoint}: {err}"))
            })?;
        // The protocol is strictly request/response, so Nagle only adds
        // latency.
        let _ = stream.set_nodelay(true);
        tokio::time::timeout(self.config.timeout, self.handshake(&mut stream))
            .await
            .map_err(|_| {
                HubError::unavailable(format!(
                    "the handshake with the hub at {endpoint} hit the deadline"
                ))
            })??;

        let (tx, rx) = mpsc::unbounded_channel();
        let (shutdown_tx, shutdown_rx) = watch::channel(None);
        let conn = {
            let mut slot = lock(&self.slot);
            slot.generation += 1;
            let conn = Arc::new(Connection {
                generation: slot.generation,
                tx,
                shutdown: shutdown_tx,
                next_request_id: self.next_request_id.clone(),
                inflight: self.inflight.clone(),
                pending: Mutex::new(Some(HashMap::new())),
                settling: watch::Sender::new(HashMap::new()),
                settling_connections: self.settling_connections.clone(),
                connection_tasks: self.connection_tasks.clone(),
            });
            // Published before the connection task exists: teardown retires
            // the slot by generation, so the slot must already name this
            // connection when the task starts, or a hub that disconnects
            // immediately after the handshake would race the insertion —
            // retiring nothing, then leaving a dead connection installed with
            // no cooldown and nothing left to ever retire it.
            slot.conn = Some(conn.clone());
            slot.cooldown_until = None;
            conn
        };
        self.connection_tasks.fetch_add(1, Ordering::AcqRel);
        tokio::spawn(run_connection(
            stream,
            rx,
            shutdown_rx,
            conn.clone(),
            Arc::downgrade(self),
            endpoint,
            self.config.timeout,
        ));
        Ok(conn)
    }

    /// Performs the mandatory connect request and the interface probe that
    /// makes the connection usable.
    async fn handshake(&self, stream: &mut TcpStream) -> Result<(), HubError> {
        let connect = WireParams::ClientConnect(proto::ClientConnectParams {
            client_name: self.config.client_name.clone(),
            client_uuid: self.client_uuid.clone(),
        });
        match self.exchange(stream, connect).await? {
            WireResult::ClientConnect(_) => {}
            other => {
                return Err(HubError::protocol(format!(
                    "the connect request answered with {}",
                    result_name(&other)
                )));
            }
        }

        let probe = WireParams::HubVersionInfo(proto::HubVersionInfoParams {});
        let info = match self.exchange(stream, probe).await? {
            WireResult::HubVersionInfo(info) => info,
            other => {
                return Err(HubError::protocol(format!(
                    "the version probe answered with {}",
                    result_name(&other)
                )));
            }
        };
        let version = info.version_info.ok_or_else(|| {
            HubError::protocol("the hub's version response carries no version info")
        })?;
        let software = version.software_version.unwrap_or_default();
        let interfaces: Vec<(i32, u32)> = version
            .interface_versions
            .iter()
            .map(|entry| (entry.interface, entry.version))
            .collect();
        debug!(
            endpoint = %self.config.endpoint,
            software_version = %format_args!("{}.{}.{}", software.major, software.minor, software.patch),
            ?interfaces,
            "hub handshake complete"
        );
        let cache_aside = proto::Interface::CacheAside as i32;
        let Some((_, advertised)) = interfaces.iter().find(|(id, _)| *id == cache_aside) else {
            return Err(HubError::protocol(format!(
                "the hub at {} does not offer the cache-aside interface",
                self.config.endpoint
            )));
        };
        // The version is enforced, not just reported: the hub's protocol doc
        // says this number changes only when the protocol changes, so a hub
        // speaking a revision this client was not written against must fail
        // the handshake (and pass reads through) rather than exchange frames
        // it may misinterpret.
        if *advertised != SUPPORTED_CACHE_ASIDE_VERSION {
            return Err(HubError::protocol(format!(
                "the hub at {} speaks cache-aside version {advertised}; \
                 this client supports version {SUPPORTED_CACHE_ASIDE_VERSION}",
                self.config.endpoint
            )));
        }
        Ok(())
    }

    /// One request and its response on a socket that no reader task owns
    /// yet. Used only by the handshake, which is strictly sequential.
    async fn exchange(
        &self,
        stream: &mut TcpStream,
        params: WireParams,
    ) -> Result<WireResult, HubError> {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let request = proto::Request {
            request_id,
            params: Some(proto::RequestParams {
                params: Some(params),
            }),
        };
        write_frame(stream, &request).await.map_err(|err| {
            HubError::unavailable(format!(
                "writing to the hub at {}: {err}",
                self.config.endpoint
            ))
        })?;
        let response: proto::Response = read_frame(stream)
            .await
            .map_err(|err| {
                HubError::unavailable(format!(
                    "reading from the hub at {}: {err}",
                    self.config.endpoint
                ))
            })?
            .ok_or_else(|| {
                HubError::unavailable(format!(
                    "the hub at {} closed the connection during the handshake",
                    self.config.endpoint
                ))
            })?;
        if response.request_id != request_id {
            return Err(HubError::protocol(format!(
                "the hub answered handshake request {request_id} with request id {}",
                response.request_id
            )));
        }
        match response.result.and_then(|result| result.result) {
            Some(WireResult::ErrorInfo(error)) => Err(HubError::protocol(format!(
                "the hub reported: {}",
                error.message
            ))),
            Some(result) => Ok(result),
            None => Err(HubError::protocol(
                "the hub's handshake response carries no result",
            )),
        }
    }

    /// Stamps the fail-fast window that follows a connection failure.
    fn enter_cooldown(&self) {
        let mut slot = lock(&self.slot);
        slot.conn = None;
        slot.cooldown_until = Some(Instant::now() + self.config.cooldown);
    }

    /// Retires connection `generation` if it is still the current one.
    fn retire(&self, generation: u64) {
        let retired = {
            let mut slot = lock(&self.slot);
            let current = slot
                .conn
                .as_ref()
                .is_some_and(|conn| conn.generation == generation);
            if current {
                slot.conn = None;
                slot.cooldown_until = Some(Instant::now() + self.config.cooldown);
            }
            current
        };
        // Outside the slot lock: a watcher woken by this takes it to reconnect.
        if retired {
            self.losses.send_modify(|losses| *losses += 1);
        }
    }

    /// The current connection, but only if it is the one `generation`
    /// identifies.
    fn connection_for(&self, generation: u64) -> Option<Arc<Connection>> {
        let slot = lock(&self.slot);
        match &slot.conn {
            Some(conn) if conn.generation == generation => Some(conn.clone()),
            _ => None,
        }
    }

    /// Queues a release without waiting for it.
    ///
    /// Handle numbers belong to the connection that issued them, so a
    /// release from a replaced connection is dropped rather than sent: the
    /// hub already released that connection's leases, and the number may now
    /// name someone else's entry.
    fn enqueue_release(&self, generation: u64, params: WireParams) {
        let Some(conn) = self.connection_for(generation) else {
            return;
        };
        conn.submit_release(params);
    }
}

impl Drop for Shared {
    fn drop(&mut self) {
        // Releases queued by the last handles are already in the channel;
        // the connection task writes them and then stops.
        if let Some(conn) = lock(&self.slot).conn.take() {
            conn.signal_shutdown(HubError::unavailable("the hub client was dropped"));
        }
    }
}

/// Sends a release and waits for the hub's acknowledgement.
async fn release_call(
    conn: &Arc<Connection>,
    timeout: Duration,
    params: WireParams,
) -> Result<(), HubError> {
    release_outcome(call(conn, timeout, params, LateRelease::None).await)
}

/// A release's answer: the hub's result code, or the failure that came
/// instead.
fn release_outcome(result: Result<WireResult, HubError>) -> Result<(), HubError> {
    let result = result?;
    let code = match &result {
        WireResult::CacheAsideClose(close) => close.result_code,
        WireResult::CacheAsideRemove(remove) => remove.result_code,
        other => {
            return Err(HubError::protocol(format!(
                "a release answered with {}",
                result_name(other)
            )));
        }
    };
    match HubResultCode::from_wire(code) {
        HubResultCode::Success => Ok(()),
        code => Err(HubError::Hub(code)),
    }
}

// ---------------------------------------------------------------------------
// In-flight accounting
// ---------------------------------------------------------------------------

/// Counts submitted-but-unretired requests so callers can wait for the
/// client to settle.
#[derive(Default)]
struct Inflight {
    count: AtomicUsize,
    idle: Notify,
}

impl Inflight {
    fn enter(self: &Arc<Self>) -> InflightGuard {
        self.count.fetch_add(1, Ordering::AcqRel);
        InflightGuard(self.clone())
    }
}

/// Retires one in-flight request when it is dropped, which happens whether
/// the request is answered, failed by a teardown, or discarded unsent.
struct InflightGuard(Arc<Inflight>);

impl Drop for InflightGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

// ---------------------------------------------------------------------------
// Connection
// ---------------------------------------------------------------------------

/// What a response that arrives after its caller gave up requires, so a
/// handle the caller never saw is not left pinning an entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LateRelease {
    /// The request cannot produce a handle.
    None,
    /// A read lease: release it with `Close`.
    Close,
    /// A write lease: release it with `Remove`, never `Close`.
    Remove,
}

/// The release a lease needs: `Remove` discards a write reservation,
/// `Close` gives back a read lease and commits a write.
fn release_params(handle: u64, remove: bool) -> WireParams {
    if remove {
        WireParams::CacheAsideRemove(proto::CacheAsideRemoveParams { handle })
    } else {
        WireParams::CacheAsideClose(proto::CacheAsideCloseParams { handle })
    }
}

/// A request the connection task has not answered yet.
enum Pending {
    /// A caller is waiting on `reply`.
    Call {
        reply: oneshot::Sender<Delivered>,
        late: LateRelease,
        _guard: InflightGuard,
    },
    /// A fire-and-forget release; its response is consumed silently.
    Release { _guard: InflightGuard },
}

/// A response travelling to its caller, carrying its own release duty.
///
/// A oneshot `send` succeeds as long as the receiver is alive, even when
/// that receiver is about to be dropped without another poll — a caller
/// whose deadline elapsed in the same instant, or whose future was dropped
/// mid-await. A lease-carrying result silently discarded that way would pin
/// its hub entry forever, so the release lives in this guard's `Drop`
/// rather than in any code path that has to observe the hand-off: whoever
/// ends up holding the value — the caller, the failed `send`, or the
/// dropped receiver — releases it exactly once unless it was consumed.
struct Delivered {
    result: Option<Result<WireResult, HubError>>,
    late: LateRelease,
    conn: Weak<Connection>,
}

impl Delivered {
    /// Consumes the response, transferring the release duty to the caller.
    fn take(mut self) -> Result<WireResult, HubError> {
        self.result.take().expect("a delivered response is present")
    }
}

impl Drop for Delivered {
    fn drop(&mut self) {
        let Some(Ok(result)) = self.result.take() else {
            return;
        };
        if let Some(conn) = self.conn.upgrade() {
            conn.release_late(&result, self.late);
        }
    }
}

/// One frame for the task that owns the socket's write half.
struct Frame {
    request_id: u64,
    params: WireParams,
}

/// One live connection to the hub.
struct Connection {
    /// Distinguishes this connection from its replacements. Hub handle
    /// numbers are scoped to the connection that issued them.
    generation: u64,
    tx: mpsc::UnboundedSender<Frame>,
    /// The out-of-band teardown signal. It deliberately does not travel the
    /// frame channel: a queued backlog must never delay a shutdown behind
    /// the writes in front of it, and repeated signals collapse into one
    /// value instead of growing a queue. The first reason wins.
    shutdown: watch::Sender<Option<HubError>>,
    next_request_id: Arc<AtomicU64>,
    inflight: Arc<Inflight>,
    /// `None` once the connection is torn down, which rejects late
    /// submissions instead of leaving them unanswered.
    pending: Mutex<Option<HashMap<u64, Pending>>>,
    /// The removals sent on this connection whose senders wait to learn
    /// when the hub is done with them, by request id; each entry's sender
    /// is told when it is.
    settling: watch::Sender<HashMap<u64, watch::Sender<bool>>>,
    settling_connections: Arc<AtomicUsize>,
    connection_tasks: Arc<AtomicUsize>,
}

impl Connection {
    /// A request id no other request of this client uses.
    fn next_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }

    /// Tells the removal waiting on `request_id`, if any, that the hub is
    /// done with it.
    fn settle(&self, request_id: u64) {
        self.settling.send_if_modified(|settling| {
            settling
                .remove(&request_id)
                .map(|settled| settled.send_replace(true))
                .is_some()
        });
    }

    /// Registers a correlation entry and queues the frame that fills it.
    /// `claim`, when given, is told once the hub is done with the request
    /// (see [`SubmittedRemove::settled`]).
    fn submit(
        &self,
        request_id: u64,
        params: WireParams,
        late: LateRelease,
        claim: Option<watch::Sender<bool>>,
    ) -> Result<oneshot::Receiver<Delivered>, HubError> {
        let (reply, receiver) = oneshot::channel();
        let pending = Pending::Call {
            reply,
            late,
            _guard: self.inflight.enter(),
        };
        self.register(request_id, pending, claim)?;
        self.dispatch_frame(request_id, params)?;
        Ok(receiver)
    }

    /// Queues a release nobody waits on. The correlation entry still exists
    /// so the hub's acknowledgement is not mistaken for a stray response.
    fn submit_release(&self, params: WireParams) {
        let request_id = self.next_request_id.fetch_add(1, Ordering::Relaxed);
        let pending = Pending::Release {
            _guard: self.inflight.enter(),
        };
        if self.register(request_id, pending, None).is_ok() {
            let _ = self.dispatch_frame(request_id, params);
        }
    }

    /// Records a request, and its settlement claim if it has one, unless
    /// the connection has stopped taking requests. The claim is recorded
    /// under the same lock that [`Connection::close_submissions`] takes, so
    /// the claims a closed connection has are all it will ever have.
    fn register(
        &self,
        request_id: u64,
        pending: Pending,
        claim: Option<watch::Sender<bool>>,
    ) -> Result<(), HubError> {
        let mut guard = lock(&self.pending);
        let map = guard
            .as_mut()
            .ok_or_else(|| HubError::unavailable("the hub connection is closed"))?;
        // Correlation entries whose caller gave up are deliberately retained
        // for their late-release duty, so a hub that accepts requests but
        // never answers them accumulates entries. This bound is the
        // backstop: a map this size means the hub is not answering, and
        // presuming the connection wedged reclaims everything through the
        // ordinary teardown.
        if map.len() >= MAX_PENDING_REQUESTS {
            drop(guard);
            let reason =
                HubError::unavailable("the hub has too many unanswered requests; presumed wedged");
            self.signal_shutdown(reason.clone());
            return Err(reason);
        }
        map.insert(request_id, pending);
        if let Some(claim) = claim {
            self.settling.send_modify(|settling| {
                settling.insert(request_id, claim);
            });
        }
        Ok(())
    }

    /// Signals the connection task to tear down for `reason`. The first
    /// signal wins; later ones are no-ops.
    fn signal_shutdown(&self, reason: HubError) {
        self.shutdown.send_if_modified(|slot| {
            if slot.is_none() {
                *slot = Some(reason);
                true
            } else {
                false
            }
        });
    }

    fn dispatch_frame(&self, request_id: u64, params: WireParams) -> Result<(), HubError> {
        if self.tx.send(Frame { request_id, params }).is_err() {
            self.take_pending(request_id);
            return Err(HubError::unavailable("the hub connection is closed"));
        }
        Ok(())
    }

    fn take_pending(&self, request_id: u64) -> Option<Pending> {
        lock(&self.pending)
            .as_mut()
            .and_then(|map| map.remove(&request_id))
    }

    /// Routes one response to the request that asked for it.
    fn dispatch(self: &Arc<Self>, response: proto::Response) {
        let request_id = response.request_id;
        // Any answer, even to a request already failed locally, means the
        // hub is done with it.
        self.settle(request_id);
        let Some(pending) = self.take_pending(request_id) else {
            debug!(request_id, "a hub response matched no pending request");
            return;
        };
        let Some(result) = response.result.and_then(|result| result.result) else {
            if let Pending::Call { reply, late, .. } = pending {
                let _ = reply.send(Delivered {
                    result: Some(Err(HubError::protocol("a hub response carries no result"))),
                    late,
                    conn: Weak::new(),
                });
            }
            return;
        };
        match pending {
            Pending::Release { .. } => {
                let outcome = match &result {
                    WireResult::CacheAsideClose(close) => Some(close.result_code),
                    WireResult::CacheAsideRemove(remove) => Some(remove.result_code),
                    WireResult::ErrorInfo(error) => {
                        debug!(message = %error.message, "the hub rejected a release");
                        None
                    }
                    _ => None,
                };
                if let Some(code) = outcome.map(HubResultCode::from_wire)
                    && code != HubResultCode::Success
                {
                    debug!(%code, "a hub release was not acknowledged");
                }
            }
            Pending::Call { reply, late, .. } => {
                let payload = match result {
                    WireResult::ErrorInfo(error) => Err(HubError::protocol(format!(
                        "the hub reported: {}",
                        error.message
                    ))),
                    other => Ok(other),
                };
                // The guard carries the release duty: a failed send drops
                // the value here, a receiver dropped without polling drops
                // it there, and either drop releases a carried lease.
                let _ = reply.send(Delivered {
                    result: Some(payload),
                    late,
                    conn: Arc::downgrade(self),
                });
            }
        }
    }

    /// Releases a lease carried by a response whose caller already gave up.
    fn release_late(&self, result: &WireResult, late: LateRelease) {
        if late == LateRelease::None {
            return;
        }
        let handle = match result {
            WireResult::CacheAsideOpenForRead(open) => open.handle,
            WireResult::CacheAsideOpenForWrite(open) => open.handle,
            _ => None,
        };
        let Some(handle) = handle else {
            return;
        };
        debug!(
            handle,
            "releasing a hub handle from a response that arrived after its deadline"
        );
        self.submit_release(release_params(handle, late == LateRelease::Remove));
    }

    /// Refuses new requests. Returns the unanswered ones, and whether any
    /// removal sent on this connection waits to settle. No claim is added
    /// after this, so that answer only ever changes from held to not held.
    fn close_submissions(&self) -> (HashMap<u64, Pending>, bool) {
        let mut guard = lock(&self.pending);
        let unanswered = guard.take().unwrap_or_default();
        let held = !self.settling.borrow().is_empty();
        (unanswered, held)
    }
}

/// Fails every request in `unanswered` with `reason`.
fn fail_requests(unanswered: HashMap<u64, Pending>, reason: &HubError) {
    for pending in unanswered.into_values() {
        if let Pending::Call { reply, late, .. } = pending {
            let _ = reply.send(Delivered {
                result: Some(Err(reason.clone())),
                late,
                conn: Weak::new(),
            });
        }
    }
}

/// Submits `params` and waits for its response under the call deadline.
///
/// A deadline that expires tears the connection down: the hub is a local
/// metadata service, so a call that cannot answer within its budget means
/// the connection is wedged — an open socket to a stopped or deadlocked
/// process — and without the teardown every later call would pay the full
/// deadline forever while the correlation map grew without bound. The
/// teardown fails the other in-flight calls, retires the slot into its
/// cooldown, and ends the connection, which releases every lease the hub
/// still holds for it. A response racing the expiry is covered either way:
/// undelivered, its correlation entry's late disposition releases the
/// lease; delivered into the dropped receiver, [`Delivered`]'s drop does.
///
/// The deadline is owned by a spawned watchdog rather than by this future,
/// so a caller that stops waiting — a cancelled request dropping the future
/// mid-flight — takes nothing with it. The watchdog waits out the same
/// deadline: a late response still has its lease released by
/// [`Delivered`]'s drop, and a hub that never answers is still presumed
/// wedged and torn down. Without that, one abandoned call against a silent
/// hub would sit in the correlation map indefinitely — a single entry never
/// reaches the backstop — while any reservation the hub made for it stayed
/// pinned until something else ended the connection.
async fn call(
    conn: &Arc<Connection>,
    timeout: Duration,
    params: WireParams,
    late: LateRelease,
) -> Result<WireResult, HubError> {
    let response = submit_call(conn, conn.next_id(), timeout, params, late, None)?;
    match response.await {
        Ok(Ok(delivered)) => delivered.take(),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(HubError::unavailable(
            "the hub connection closed before the response arrived",
        )),
    }
}

/// Submits `params` under [`call`]'s watchdog and returns the channel its
/// outcome arrives on. The request is queued before this returns, so
/// dropping the channel stops only the waiting.
fn submit_call(
    conn: &Arc<Connection>,
    request_id: u64,
    timeout: Duration,
    params: WireParams,
    late: LateRelease,
    claim: Option<watch::Sender<bool>>,
) -> Result<oneshot::Receiver<Result<Delivered, HubError>>, HubError> {
    let receiver = conn.submit(request_id, params, late, claim)?;
    let (relay, response) = oneshot::channel();
    let watchdog = conn.clone();
    tokio::spawn(async move {
        let outcome = match tokio::time::timeout(timeout, receiver).await {
            Ok(Ok(delivered)) => Ok(delivered),
            Ok(Err(_)) => Err(HubError::unavailable(
                "the hub connection closed before the response arrived",
            )),
            Err(_) => {
                let reason = HubError::unavailable(format!(
                    "a hub request exceeded its {}ms deadline; the connection is presumed wedged",
                    timeout.as_millis()
                ));
                watchdog.signal_shutdown(reason.clone());
                Err(reason)
            }
        };
        // A caller that stopped listening drops the outcome right here, and
        // a dropped `Delivered` releases any lease it carries.
        let _ = relay.send(outcome);
    });
    Ok(response)
}

/// Owns one socket for its whole life: writes queued frames, reads
/// responses, and tears the connection down when either side stops.
async fn run_connection(
    stream: TcpStream,
    rx: mpsc::UnboundedReceiver<Frame>,
    shutdown: watch::Receiver<Option<HubError>>,
    conn: Arc<Connection>,
    shared: Weak<Shared>,
    endpoint: String,
    write_timeout: Duration,
) {
    // Declared first so it is released last, after the socket closes.
    let _task = CountGuard::adopt(conn.connection_tasks.clone());
    // A task that ends without running its teardown, as when its runtime
    // shuts down, still leaves the client able to dial again and has not
    // seen the hub finish with anything.
    let _ended = EndOnExit {
        conn: conn.clone(),
        shared: shared.clone(),
    };
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = tokio::spawn(read_loop(read_half, conn.clone(), endpoint.clone()));
    let reason = write_loop(&mut write_half, rx, shutdown, &endpoint, write_timeout).await;
    // Half-close: the hub sees the end of the requests, while the read half
    // stays open to hear what the hub still says.
    let _ = tokio::io::AsyncWriteExt::shutdown(&mut write_half).await;
    debug!(endpoint = %endpoint, generation = conn.generation, %reason, "hub connection ended");
    // A hub may still act on a removal frame it already holds, so while a
    // removal's sender waits to learn when the hub is done with it, the
    // socket stays open until the hub answers it or closes its end. Nothing
    // else keeps an ended connection open.
    //
    // Whether this connection is held is decided as it stops taking
    // requests, and it is counted before its slot is vacated: a caller that
    // sees the slot vacant, or is woken by the loss, then finds the count
    // already in place and does not dial past the bound.
    //
    // The count is owned by a guard, so a task that stops while it waits
    // here gives the place back and the client can dial again.
    let (unanswered, held) = conn.close_submissions();
    let held_place = held.then(|| CountGuard::take(conn.settling_connections.clone()));
    // Retire the connection before failing its requests so a caller that
    // retries immediately sees the cooldown rather than this dead socket.
    if let Some(shared) = shared.upgrade() {
        shared.retire(conn.generation);
    }
    fail_requests(unanswered, &reason);
    let mut read_end = None;
    if held {
        let mut settling = conn.settling.subscribe();
        tokio::select! {
            // A reader that did not run to its end says nothing about the
            // hub.
            end = &mut reader => read_end = Some(end.unwrap_or(ReadEnd::Unknown)),
            _ = settling.wait_for(HashMap::is_empty) => {}
        }
    }
    drop(held_place);
    if read_end.is_none() {
        reader.abort();
        let _ = reader.await;
    }
    // Nothing more is heard on this connection. Only the hub closing its end
    // settles the removals still waiting; otherwise their senders learn that
    // the client cannot tell (`Settlement::Unknown`).
    let hub_closed = read_end == Some(ReadEnd::HubClosed);
    conn.settling.send_modify(|settling| {
        for (_, settled) in settling.drain() {
            if hub_closed {
                settled.send_replace(true);
            }
        }
    });
    drop(write_half);
}

/// One unit of a shared count, given back when dropped: on a task's normal
/// end and when the task is dropped at an await point alike.
struct CountGuard(Arc<AtomicUsize>);

impl CountGuard {
    /// Adds one to `count` and owns it.
    fn take(count: Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(count)
    }

    /// Owns one unit the caller already added to `count`.
    fn adopt(count: Arc<AtomicUsize>) -> Self {
        Self(count)
    }
}

impl Drop for CountGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Ends a connection when its task exits, however it exits. The task's own
/// teardown has done all of this by its normal end, and each step does
/// nothing the second time. A task dropped before that, as when its runtime
/// shuts down, still stops taking requests, vacates the client's slot so a
/// surviving clone dials again, fails what was unanswered, and tells the
/// removals still waiting that the client cannot learn when the hub is done
/// with them: it has not seen the hub finish with anything.
struct EndOnExit {
    conn: Arc<Connection>,
    shared: Weak<Shared>,
}

impl Drop for EndOnExit {
    fn drop(&mut self) {
        let (unanswered, _) = self.conn.close_submissions();
        if let Some(shared) = self.shared.upgrade() {
            shared.retire(self.conn.generation);
        }
        fail_requests(
            unanswered,
            &HubError::unavailable("the hub connection's task ended"),
        );
        self.conn.settling.send_modify(HashMap::clear);
    }
}

/// Writes queued frames until the channel closes or a shutdown is
/// signalled.
///
/// The shutdown signal is honoured between AND during writes: it arrives
/// out of band rather than queued behind the frames, so a backlog of
/// pending writes — each individually within its deadline against a
/// slow-reading hub — cannot postpone a teardown by the length of the
/// queue. A write abandoned mid-frame corrupts the stream, which is
/// irrelevant on a connection that is being torn down. Each write also
/// carries its own deadline: a hub that cannot drain one small frame
/// within the call budget is wedged.
async fn write_loop(
    write_half: &mut tokio::net::tcp::OwnedWriteHalf,
    mut rx: mpsc::UnboundedReceiver<Frame>,
    mut shutdown: watch::Receiver<Option<HubError>>,
    endpoint: &str,
    write_timeout: Duration,
) -> HubError {
    loop {
        if let Some(reason) = shutdown.borrow_and_update().clone() {
            return reason;
        }
        let frame = tokio::select! {
            biased;
            _ = shutdown.changed() => continue,
            frame = rx.recv() => match frame {
                Some(frame) => frame,
                None => {
                    return HubError::unavailable("the hub client released its connection");
                }
            },
        };
        let request = proto::Request {
            request_id: frame.request_id,
            params: Some(proto::RequestParams {
                params: Some(frame.params),
            }),
        };
        let write = tokio::time::timeout(write_timeout, write_frame(write_half, &request));
        tokio::pin!(write);
        tokio::select! {
            biased;
            _ = shutdown.changed() => continue,
            result = &mut write => match result {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    return HubError::unavailable(format!(
                        "writing to the hub at {endpoint}: {err}"
                    ));
                }
                Err(_) => {
                    return HubError::unavailable(format!(
                        "a write to the hub at {endpoint} exceeded its deadline; \
                         the connection is presumed wedged"
                    ));
                }
            },
        }
    }
}

/// How a connection's read side ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadEnd {
    /// The hub closed or reset its end of the connection.
    HubClosed,
    /// The socket failed without the hub having closed it, so the hub may
    /// still hold the connection and the requests sent on it.
    Unknown,
}

impl ReadEnd {
    /// What a failed socket read says about the hub's end. `read_frame`
    /// reports a stream that ended inside a frame as `UnexpectedEof`.
    fn of_error(err: &std::io::Error) -> Self {
        match err.kind() {
            std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset => {
                Self::HubClosed
            }
            _ => Self::Unknown,
        }
    }
}

/// Reads responses until the socket ends or one cannot be decoded, tells the
/// writer to stop, and returns how the read side ended.
///
/// A frame that cannot be decoded ends the conversation but not the
/// connection: the hub has not closed its end, so the bytes that follow are
/// read and discarded until it does. The connection's task stops this once
/// no removal waits on the answer.
async fn read_loop(
    mut read_half: tokio::net::tcp::OwnedReadHalf,
    conn: Arc<Connection>,
    endpoint: String,
) -> ReadEnd {
    let (reason, end) = loop {
        match read_frame::<_, proto::Response>(&mut read_half).await {
            Ok(Some(response)) => conn.dispatch(response),
            Ok(None) => {
                break (
                    HubError::unavailable(format!("the hub at {endpoint} closed the connection")),
                    Some(ReadEnd::HubClosed),
                );
            }
            Err(err) => {
                // `read_frame` reports an oversize or undecodable frame as
                // `InvalidData`; the socket itself is still open.
                let end = (err.kind() != std::io::ErrorKind::InvalidData)
                    .then(|| ReadEnd::of_error(&err));
                break (
                    HubError::unavailable(format!("reading from the hub at {endpoint}: {err}")),
                    end,
                );
            }
        }
    };
    conn.signal_shutdown(reason);
    if let Some(end) = end {
        return end;
    }
    let mut discarded = [0u8; 4096];
    loop {
        match tokio::io::AsyncReadExt::read(&mut read_half, &mut discarded).await {
            Ok(0) => return ReadEnd::HubClosed,
            Ok(_) => {}
            Err(err) => return ReadEnd::of_error(&err),
        }
    }
}

/// Locks a mutex this crate only ever holds for a few statements, treating
/// poisoning as "the previous holder panicked, the data is still ours".
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Names a response variant for diagnostics.
fn result_name(result: &WireResult) -> &'static str {
    match result {
        WireResult::ClientConnect(_) => "a client-connect result",
        WireResult::HubVersionInfo(_) => "a hub-version-info result",
        WireResult::CacheAsideVersionInfo(_) => "a cache-aside-version-info result",
        WireResult::CacheAsideConnect(_) => "a cache-aside-connect result",
        WireResult::CacheAsideOpenForRead(_) => "an open-for-read result",
        WireResult::CacheAsideOpenForWrite(_) => "an open-for-write result",
        WireResult::CacheAsideClose(_) => "a close result",
        WireResult::CacheAsideRemove(_) => "a remove result",
        WireResult::ErrorInfo(_) => "an error result",
        _ => "a block-cache result",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::net::TcpListener;

    const CACHE_ASIDE: i32 = proto::Interface::CacheAside as i32;
    const BLOCK_CACHE: i32 = proto::Interface::BlockCache as i32;

    const SUCCESS: i32 = 0;
    const ALREADY_EXISTS: i32 = 2;
    const TOO_LARGE: i32 = 3;
    const INTERNAL: i32 = 5;
    const NOT_FOUND: i32 = 6;
    const PENDING_WRITE: i32 = 7;

    /// What the scripted hub writes to a connection.
    enum Outbound {
        Response(proto::Response),
        /// Bytes written as they are, framed or not.
        Raw(Vec<u8>),
    }

    /// What the scripted hub does with a cache-aside open.
    enum Reaction {
        /// Answer immediately.
        Now(WireResult),
        /// Record the request and say nothing; the test answers it by hand
        /// with [`ScriptedHub::respond`].
        Silent,
        /// Hang up mid-conversation.
        Disconnect,
    }

    /// A hub that speaks the real framing and answers from a script.
    ///
    /// It handles the handshake and acknowledges every release, so tests
    /// only script the opens they care about.
    struct ScriptedHub {
        addr: SocketAddr,
        state: Arc<HubState>,
    }

    struct HubState {
        /// `(interface, version)` pairs the version probe advertises.
        interfaces: Vec<(i32, u32)>,
        responder: Box<dyn Fn(&WireParams) -> Reaction + Send + Sync>,
        connections: AtomicUsize,
        requests: Mutex<Vec<proto::Request>>,
        out: Mutex<Option<mpsc::UnboundedSender<Outbound>>>,
        /// Keeps every socket open after the client closes its end, for as
        /// long as it is set.
        linger: std::sync::atomic::AtomicBool,
        /// Leaves every Remove unanswered.
        silent_removes: std::sync::atomic::AtomicBool,
    }

    impl HubState {
        fn react(&self, request: &proto::Request) -> Reaction {
            let Some(params) = request.params.as_ref().and_then(|p| p.params.as_ref()) else {
                return Reaction::Silent;
            };
            match params {
                WireParams::ClientConnect(_) => {
                    Reaction::Now(WireResult::ClientConnect(proto::ClientConnectResult {}))
                }
                WireParams::HubVersionInfo(_) => {
                    Reaction::Now(WireResult::HubVersionInfo(proto::HubVersionInfoResult {
                        version_info: Some(proto::VersionInfo {
                            software_version: Some(proto::SemVer {
                                major: 1,
                                minor: 2,
                                patch: 3,
                            }),
                            interface_versions: self
                                .interfaces
                                .iter()
                                .map(|(interface, version)| proto::InterfaceVersion {
                                    interface: *interface,
                                    version: *version,
                                })
                                .collect(),
                        }),
                    }))
                }
                WireParams::CacheAsideClose(_) => {
                    Reaction::Now(WireResult::CacheAsideClose(proto::CacheAsideCloseResult {
                        result_code: SUCCESS,
                    }))
                }
                WireParams::CacheAsideRemove(_) if self.silent_removes.load(Ordering::SeqCst) => {
                    Reaction::Silent
                }
                WireParams::CacheAsideRemove(_) => Reaction::Now(WireResult::CacheAsideRemove(
                    proto::CacheAsideRemoveResult {
                        result_code: SUCCESS,
                    },
                )),
                other => (self.responder)(other),
            }
        }
    }

    impl ScriptedHub {
        async fn start(
            interfaces: Vec<(i32, u32)>,
            responder: impl Fn(&WireParams) -> Reaction + Send + Sync + 'static,
        ) -> Self {
            let state = Arc::new(HubState {
                interfaces,
                responder: Box::new(responder),
                connections: AtomicUsize::new(0),
                requests: Mutex::new(Vec::new()),
                out: Mutex::new(None),
                linger: Default::default(),
                silent_removes: Default::default(),
            });
            let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
            let addr = listener.local_addr().expect("local addr");
            let accepting = state.clone();
            tokio::spawn(async move {
                while let Ok((socket, _)) = listener.accept().await {
                    accepting.connections.fetch_add(1, Ordering::SeqCst);
                    tokio::spawn(serve(socket, accepting.clone()));
                }
            });
            Self { addr, state }
        }

        /// A hub that offers the cache-aside interface at the supported
        /// version.
        async fn cache_aside(
            responder: impl Fn(&WireParams) -> Reaction + Send + Sync + 'static,
        ) -> Self {
            Self::start(vec![(CACHE_ASIDE, 1)], responder).await
        }

        fn client(&self, timeout: Duration, cooldown: Duration) -> HubCacheClient {
            HubCacheClient::new(HubClientConfig {
                endpoint: self.addr.to_string(),
                client_name: "ovstorage-test".to_string(),
                timeout,
                cooldown,
            })
        }

        /// The default client: deadlines long enough that only a real stall
        /// trips them, and a cooldown long enough that nothing re-dials by
        /// accident.
        fn default_client(&self) -> HubCacheClient {
            self.client(Duration::from_secs(5), Duration::from_secs(60))
        }

        fn connections(&self) -> usize {
            self.state.connections.load(Ordering::SeqCst)
        }

        fn requests(&self) -> Vec<proto::Request> {
            lock(&self.state.requests).clone()
        }

        /// The parameter variants received so far, in arrival order.
        fn request_names(&self) -> Vec<&'static str> {
            self.requests().iter().map(param_name).collect()
        }

        /// `(request_id, key)` for every open of `kind`.
        fn opens(&self, write: bool) -> Vec<(u64, String)> {
            self.requests()
                .iter()
                .filter_map(|request| {
                    match request.params.as_ref().and_then(|p| p.params.as_ref())? {
                        WireParams::CacheAsideOpenForRead(open) if !write => {
                            Some((request.request_id, open.key.clone()))
                        }
                        WireParams::CacheAsideOpenForWrite(open) if write => {
                            Some((request.request_id, open.key.clone()))
                        }
                        _ => None,
                    }
                })
                .collect()
        }

        fn closed(&self) -> Vec<u64> {
            self.released(false)
        }

        fn removed(&self) -> Vec<u64> {
            self.released(true)
        }

        fn released(&self, remove: bool) -> Vec<u64> {
            self.requests()
                .iter()
                .filter_map(|request| {
                    match request.params.as_ref().and_then(|p| p.params.as_ref())? {
                        WireParams::CacheAsideClose(close) if !remove => Some(close.handle),
                        WireParams::CacheAsideRemove(rm) if remove => Some(rm.handle),
                        _ => None,
                    }
                })
                .collect()
        }

        /// Answers a request the script left silent.
        fn respond(&self, request_id: u64, result: WireResult) {
            let out = lock(&self.state.out)
                .as_ref()
                .expect("a live connection")
                .clone();
            out.send(Outbound::Response(proto::Response {
                request_id,
                result: Some(proto::ResponseResult {
                    result: Some(result),
                }),
            }))
            .expect("the connection writer is running");
        }

        /// Writes `bytes` to the live connection as they are.
        fn send_raw(&self, bytes: &[u8]) {
            lock(&self.state.out)
                .as_ref()
                .expect("a live connection")
                .send(Outbound::Raw(bytes.to_vec()))
                .expect("the connection writer is running");
        }

        async fn wait_for(&self, what: &str, mut ready: impl FnMut(&Self) -> bool) {
            for _ in 0..5_000 {
                if ready(self) {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            panic!("timed out waiting for {what}");
        }
    }

    async fn serve(socket: TcpStream, state: Arc<HubState>) {
        let _ = socket.set_nodelay(true);
        let (mut read_half, mut write_half) = socket.into_split();
        let (out, mut outbox) = mpsc::unbounded_channel::<Outbound>();
        *lock(&state.out) = Some(out.clone());
        let writer = tokio::spawn(async move {
            while let Some(outbound) = outbox.recv().await {
                let written = match outbound {
                    Outbound::Response(response) => write_frame(&mut write_half, &response).await,
                    Outbound::Raw(bytes) => {
                        tokio::io::AsyncWriteExt::write_all(&mut write_half, &bytes).await
                    }
                };
                if written.is_err() {
                    return;
                }
            }
        });
        while let Ok(Some(request)) = read_frame::<_, proto::Request>(&mut read_half).await {
            lock(&state.requests).push(request.clone());
            match state.react(&request) {
                Reaction::Now(result) => {
                    let _ = out.send(Outbound::Response(proto::Response {
                        request_id: request.request_id,
                        result: Some(proto::ResponseResult {
                            result: Some(result),
                        }),
                    }));
                }
                Reaction::Silent => {}
                Reaction::Disconnect => break,
            }
        }
        // Neither answers nor closes while it lingers.
        while state.linger.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        drop(read_half);
        writer.abort();
        // The write half closes with the writer, and the hub's end with it.
        let _ = writer.await;
    }

    fn param_name(request: &proto::Request) -> &'static str {
        match request.params.as_ref().and_then(|p| p.params.as_ref()) {
            Some(WireParams::ClientConnect(_)) => "client-connect",
            Some(WireParams::HubVersionInfo(_)) => "hub-version-info",
            Some(WireParams::CacheAsideOpenForRead(_)) => "open-for-read",
            Some(WireParams::CacheAsideOpenForWrite(_)) => "open-for-write",
            Some(WireParams::CacheAsideClose(_)) => "close",
            Some(WireParams::CacheAsideRemove(_)) => "remove",
            _ => "other",
        }
    }

    fn read_result(code: i32, handle: Option<u64>, local_file: Option<&str>) -> WireResult {
        WireResult::CacheAsideOpenForRead(proto::CacheAsideOpenForReadResult {
            result_code: code,
            local_file: local_file.map(str::to_string),
            handle,
        })
    }

    fn write_result(code: i32, handle: Option<u64>, local_file: Option<&str>) -> WireResult {
        WireResult::CacheAsideOpenForWrite(proto::CacheAsideOpenForWriteResult {
            result_code: code,
            local_file: local_file.map(str::to_string),
            handle,
        })
    }

    #[tokio::test]
    async fn the_handshake_precedes_the_first_operation() {
        let hub =
            ScriptedHub::cache_aside(|_| Reaction::Now(read_result(NOT_FOUND, None, None))).await;
        let client = hub.default_client();

        let outcome = client.open_for_read("k", "s3", "bin").await.expect("opens");

        assert!(matches!(outcome, ReadOpen::NotCached));
        assert_eq!(
            hub.request_names(),
            vec!["client-connect", "hub-version-info", "open-for-read"]
        );
    }

    #[tokio::test]
    async fn the_handshake_happens_once_for_many_operations() {
        let hub =
            ScriptedHub::cache_aside(|_| Reaction::Now(read_result(NOT_FOUND, None, None))).await;
        let client = hub.default_client();

        for _ in 0..3 {
            client.open_for_read("k", "s3", "bin").await.expect("opens");
        }

        assert_eq!(hub.connections(), 1);
        assert_eq!(
            hub.request_names(),
            vec![
                "client-connect",
                "hub-version-info",
                "open-for-read",
                "open-for-read",
                "open-for-read"
            ]
        );
    }

    #[tokio::test]
    async fn out_of_order_responses_correlate_by_request_id() {
        let hub = ScriptedHub::cache_aside(|_| Reaction::Silent).await;
        let client = hub.default_client();

        let alpha = {
            let client = client.clone();
            tokio::spawn(async move { client.open_for_read("alpha", "s3", "bin").await })
        };
        let beta = {
            let client = client.clone();
            tokio::spawn(async move { client.open_for_read("beta", "s3", "bin").await })
        };
        hub.wait_for("two opens", |hub| hub.opens(false).len() == 2)
            .await;

        let opens = hub.opens(false);
        // A response nobody is waiting for is dropped, not fatal.
        hub.respond(9_999, read_result(NOT_FOUND, None, None));
        // Answer the second arrival first: correlation, not ordering,
        // decides who gets which answer.
        hub.respond(opens[1].0, read_result(NOT_FOUND, None, None));
        hub.respond(opens[0].0, read_result(SUCCESS, Some(7), Some("/cache/7")));

        let alpha = alpha.await.expect("task").expect("opens");
        let beta = beta.await.expect("task").expect("opens");
        let (first, second) = if opens[0].1 == "alpha" {
            (alpha, beta)
        } else {
            (beta, alpha)
        };
        let ReadOpen::Opened(handle) = first else {
            panic!("the first request asked for the cached entry");
        };
        assert_eq!(handle.path(), Path::new("/cache/7"));
        assert!(matches!(second, ReadOpen::NotCached));
    }

    #[tokio::test]
    async fn a_hub_speaking_an_unsupported_cache_aside_version_is_refused() {
        let hub = ScriptedHub::start(vec![(CACHE_ASIDE, 2)], |_| Reaction::Silent).await;
        let client = hub.default_client();

        let err = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the handshake rejects the revision");
        assert!(matches!(err, HubError::Protocol(_)), "{err}");
        assert!(err.to_string().contains("version 2"), "{err}");
    }

    #[tokio::test]
    async fn a_hub_without_the_cache_aside_interface_is_a_protocol_error() {
        let hub = ScriptedHub::start(vec![(BLOCK_CACHE, 1)], |_| Reaction::Silent).await;
        let client = hub.default_client();

        let first = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the handshake rejects the hub");
        assert!(matches!(first, HubError::Protocol(_)), "{first}");
        assert!(!first.is_unavailable());

        // The failed handshake starts a cooldown, so the next call fails
        // fast without a second dial.
        let second = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the cooldown fails fast");
        assert!(second.is_unavailable(), "{second}");
        assert_eq!(hub.connections(), 1);
    }

    #[tokio::test]
    async fn open_for_read_maps_every_expected_result_code() {
        let hub = ScriptedHub::cache_aside(|params| {
            let WireParams::CacheAsideOpenForRead(open) = params else {
                return Reaction::Silent;
            };
            Reaction::Now(match open.key.as_str() {
                "hit" => read_result(SUCCESS, Some(11), Some("/cache/11")),
                "miss" => read_result(NOT_FOUND, None, None),
                "pending" => read_result(PENDING_WRITE, None, None),
                _ => read_result(INTERNAL, None, None),
            })
        })
        .await;
        let client = hub.default_client();

        let hit = client.open_for_read("hit", "s3", "bin").await.expect("hit");
        let ReadOpen::Opened(handle) = hit else {
            panic!("success opens a handle");
        };
        assert_eq!(handle.path(), Path::new("/cache/11"));
        handle.close().await.expect("close succeeds");

        assert!(matches!(
            client
                .open_for_read("miss", "s3", "bin")
                .await
                .expect("miss"),
            ReadOpen::NotCached
        ));
        assert!(matches!(
            client
                .open_for_read("pending", "s3", "bin")
                .await
                .expect("pending"),
            ReadOpen::PendingWrite
        ));
        let unexpected = client
            .open_for_read("boom", "s3", "bin")
            .await
            .expect_err("an internal error is not an outcome");
        assert!(
            matches!(unexpected, HubError::Hub(HubResultCode::Internal)),
            "{unexpected}"
        );
        assert_eq!(hub.closed(), vec![11]);
    }

    #[tokio::test]
    async fn open_for_write_maps_every_expected_result_code() {
        let hub = ScriptedHub::cache_aside(|params| {
            let WireParams::CacheAsideOpenForWrite(open) = params else {
                return Reaction::Silent;
            };
            Reaction::Now(match open.key.as_str() {
                "fresh" => write_result(SUCCESS, Some(21), Some("/cache/21")),
                "present" => write_result(ALREADY_EXISTS, None, None),
                _ => write_result(TOO_LARGE, None, None),
            })
        })
        .await;
        let client = hub.default_client();

        let fresh = client
            .open_for_write("fresh", "s3", "bin", 64)
            .await
            .expect("fresh");
        let WriteOpen::Opened(handle) = fresh else {
            panic!("success opens a handle");
        };
        assert_eq!(handle.path(), Path::new("/cache/21"));
        handle.commit().await.expect("commit succeeds");

        assert!(matches!(
            client
                .open_for_write("present", "s3", "bin", 64)
                .await
                .expect("present"),
            WriteOpen::AlreadyExists
        ));
        assert!(matches!(
            client
                .open_for_write("huge", "s3", "bin", u64::MAX)
                .await
                .expect("huge"),
            WriteOpen::TooLarge
        ));
        // Committing is a Close; the entry is published, never removed.
        assert_eq!(hub.closed(), vec![21]);
        assert!(hub.removed().is_empty());
    }

    #[tokio::test]
    async fn an_error_result_is_a_protocol_error() {
        let hub = ScriptedHub::cache_aside(|_| {
            Reaction::Now(WireResult::ErrorInfo(proto::ErrorInfoResult {
                message: "the cache is wedged".to_string(),
            }))
        })
        .await;
        let client = hub.default_client();

        let err = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("an error result fails the call");

        assert!(matches!(err, HubError::Protocol(_)), "{err}");
        assert!(err.to_string().contains("the cache is wedged"));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_hub_hoarding_unanswered_requests_trips_the_backstop() {
        let hub = ScriptedHub::cache_aside(|_| Reaction::Silent).await;
        // Deadlines long enough that nothing expires while the map fills:
        // the backstop, not the per-call timeout, must be what trips.
        let client = hub.client(Duration::from_secs(600), Duration::from_secs(600));

        let mut hoarded = tokio::task::JoinSet::new();
        for _ in 0..MAX_PENDING_REQUESTS {
            let client = client.clone();
            hoarded.spawn(async move { client.open_for_read("k", "s3", "bin").await });
        }
        while client.pending_ops() < MAX_PENDING_REQUESTS {
            tokio::task::yield_now().await;
        }

        let err = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the backstop trips");
        assert!(err.to_string().contains("unanswered"), "{err}");

        // Presuming the connection wedged reclaims everything: the teardown
        // fails every hoarded call and the client settles.
        while let Some(result) = hoarded.join_next().await {
            let outcome = result.expect("the task completes");
            assert!(outcome.expect_err("torn down").is_unavailable());
        }
        client.quiesce().await;
        assert_eq!(client.pending_ops(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn a_deadline_expiry_tears_down_the_wedged_connection() {
        let hub = ScriptedHub::cache_aside(|_| Reaction::Silent).await;
        let deadline = Duration::from_millis(60);
        let client = hub.client(deadline, Duration::from_secs(60));

        let call = {
            let client = client.clone();
            tokio::spawn(async move { client.open_for_read("k", "s3", "bin").await })
        };
        observe_without_advancing_time("the open to reach the hub", || hub.opens(false).len() == 1)
            .await;
        tokio::time::advance(deadline).await;
        let err = without_advancing_time("the silent open to expire", call)
            .await
            .expect("the caller completes")
            .expect_err("the deadline expires");
        assert!(err.is_unavailable(), "{err}");

        // The teardown fails the correlation map: the client settles rather
        // than holding the abandoned entry (and its in-flight guard)
        // forever.
        without_advancing_time("the client to quiesce", client.quiesce()).await;
        assert_eq!(client.pending_ops(), 0);

        // The slot is in its cooldown: the next call fails fast rather than
        // paying another full deadline against the wedged hub, and no
        // second connection is dialled.
        let second = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the cooldown fails fast");
        assert!(second.is_unavailable(), "{second}");
        assert!(second.to_string().contains("cooldown"), "{second}");
        assert_eq!(hub.connections(), 1);
    }

    #[tokio::test]
    async fn the_failure_cooldown_is_visible_without_dialling() {
        let client = HubCacheClient::new(HubClientConfig {
            // A port in the reserved range nothing listens on: the dial is
            // refused immediately.
            endpoint: "127.0.0.1:1".to_string(),
            client_name: "ovstorage-test".to_string(),
            timeout: Duration::from_millis(500),
            cooldown: Duration::from_secs(60),
        });
        assert!(
            !client.unavailable(),
            "a fresh client has not failed at anything yet"
        );

        client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("nothing listens on the endpoint");
        assert!(
            client.unavailable(),
            "the failed dial's cooldown is observable without I/O"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn an_abandoned_call_still_enforces_its_deadline_on_a_silent_hub() {
        let hub = ScriptedHub::cache_aside(|_| Reaction::Silent).await;
        let timeout = Duration::from_millis(60);
        let client = hub.client(timeout, Duration::from_secs(60));

        // The caller stops waiting mid-flight: the open has reached the hub,
        // then its future is dropped. The correlation entry stays behind for
        // its late-release duty.
        let call = {
            let client = client.clone();
            tokio::spawn(async move { client.open_for_read("k", "s3", "bin").await })
        };
        // Keep the runtime runnable while real TCP I/O progresses, so paused
        // time cannot auto-advance to the deadline before the caller aborts.
        // A wall-clock bound still catches a request that never reaches the hub.
        let waiting = std::time::Instant::now();
        while hub.opens(false).is_empty() {
            assert!(
                waiting.elapsed() < Duration::from_secs(10),
                "timed out waiting for the open to reach the hub"
            );
            tokio::task::yield_now().await;
        }
        call.abort();
        assert!(
            call.await
                .expect_err("the caller is aborted")
                .is_cancelled()
        );
        assert_eq!(client.pending_ops(), 1);

        // The dropped future did not take the deadline with it: one entry
        // never reaches the backstop, so without the watchdog this silent
        // hub would hold the entry — and any reservation behind it — until
        // something else ended the connection. The watchdog presumes the
        // connection wedged and the teardown reclaims everything.
        tokio::time::advance(timeout).await;
        tokio::time::timeout(Duration::from_secs(10), client.quiesce())
            .await
            .expect("the abandoned call's deadline tears the connection down");
        assert_eq!(client.pending_ops(), 0);
        let next = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the cooldown fails fast");
        assert!(next.is_unavailable(), "{next}");
        assert_eq!(hub.connections(), 1);
    }

    #[tokio::test]
    async fn a_delivered_response_dropped_unread_releases_its_lease() {
        let hub = ScriptedHub::cache_aside(|_| {
            Reaction::Now(read_result(SUCCESS, Some(51), Some("/cache/51")))
        })
        .await;
        let client = hub.default_client();
        let ReadOpen::Opened(handle) = client.open_for_read("k", "s3", "bin").await.expect("opens")
        else {
            panic!("success opens a handle");
        };
        let conn = lock(&client.shared.slot)
            .conn
            .clone()
            .expect("the open left a live connection");

        // A lease-carrying response that reached a receiver nothing will
        // poll again — a deadline or a dropped caller future — is dropped
        // unread; the guard, not the caller, gives the lease back.
        drop(Delivered {
            result: Some(Ok(read_result(SUCCESS, Some(77), Some("/cache/77")))),
            late: LateRelease::Close,
            conn: Arc::downgrade(&conn),
        });
        hub.wait_for("the unread read lease is closed", |hub| {
            hub.closed() == vec![77]
        })
        .await;

        drop(Delivered {
            result: Some(Ok(write_result(SUCCESS, Some(78), Some("/cache/78")))),
            late: LateRelease::Remove,
            conn: Arc::downgrade(&conn),
        });
        hub.wait_for("the unread write lease is removed", |hub| {
            hub.removed() == vec![78]
        })
        .await;

        drop(handle);
        client.quiesce().await;
        assert_eq!(hub.closed(), vec![77, 51]);
    }

    #[tokio::test]
    async fn a_dropped_read_handle_closes_its_lease() {
        let hub = ScriptedHub::cache_aside(|_| {
            Reaction::Now(read_result(SUCCESS, Some(31), Some("/cache/31")))
        })
        .await;
        let client = hub.default_client();

        let ReadOpen::Opened(handle) = client.open_for_read("k", "s3", "bin").await.expect("opens")
        else {
            panic!("success opens a handle");
        };
        drop(handle);
        client.quiesce().await;

        assert_eq!(hub.closed(), vec![31]);
        assert!(hub.removed().is_empty());
        assert_eq!(client.pending_ops(), 0);
    }

    #[tokio::test]
    async fn a_dropped_write_handle_removes_its_lease() {
        let hub = ScriptedHub::cache_aside(|_| {
            Reaction::Now(write_result(SUCCESS, Some(32), Some("/cache/32")))
        })
        .await;
        let client = hub.default_client();

        let WriteOpen::Opened(handle) = client
            .open_for_write("k", "s3", "bin", 64)
            .await
            .expect("opens")
        else {
            panic!("success opens a handle");
        };
        drop(handle);
        client.quiesce().await;

        // An uncommitted write is never implicitly committed.
        assert_eq!(hub.removed(), vec![32]);
        assert!(hub.closed().is_empty());
    }

    #[tokio::test]
    async fn an_aborted_write_handle_removes_its_lease() {
        let hub = ScriptedHub::cache_aside(|_| {
            Reaction::Now(write_result(SUCCESS, Some(33), Some("/cache/33")))
        })
        .await;
        let client = hub.default_client();

        let WriteOpen::Opened(handle) = client
            .open_for_write("k", "s3", "bin", 64)
            .await
            .expect("opens")
        else {
            panic!("success opens a handle");
        };
        handle.abort().await;

        assert_eq!(hub.removed(), vec![33]);
        assert!(hub.closed().is_empty());
    }

    #[tokio::test]
    async fn a_handle_from_a_replaced_connection_releases_nothing() {
        let hub = ScriptedHub::cache_aside(|params| {
            let WireParams::CacheAsideOpenForRead(open) = params else {
                return Reaction::Silent;
            };
            if open.key == "hangup" {
                return Reaction::Disconnect;
            }
            Reaction::Now(read_result(SUCCESS, Some(5), Some("/cache/5")))
        })
        .await;
        // A zero cooldown lets the next call re-dial immediately.
        let client = hub.client(Duration::from_secs(5), Duration::ZERO);

        let ReadOpen::Opened(stale) = client
            .open_for_read("first", "s3", "bin")
            .await
            .expect("opens")
        else {
            panic!("success opens a handle");
        };
        let err = client
            .open_for_read("hangup", "s3", "bin")
            .await
            .expect_err("the hub hung up");
        assert!(err.is_unavailable(), "{err}");

        let ReadOpen::Opened(live) = client
            .open_for_read("second", "s3", "bin")
            .await
            .expect("re-dials")
        else {
            panic!("success opens a handle");
        };
        assert_eq!(hub.connections(), 2);

        // The stale handle's number belongs to the connection that is gone;
        // sending it now would release someone else's entry.
        assert!(stale.remove().await.unwrap_err().is_unavailable());
        assert!(hub.removed().is_empty());
        drop(live);
        client.quiesce().await;

        assert_eq!(hub.closed(), vec![5]);
    }

    #[tokio::test]
    async fn a_connection_failure_fails_fast_for_the_cooldown() {
        let hub = ScriptedHub::cache_aside(|_| Reaction::Disconnect).await;
        let client = hub.client(Duration::from_secs(5), Duration::from_secs(60));

        let first = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the hub hung up");
        assert!(first.is_unavailable(), "{first}");

        let second = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("the cooldown fails fast");
        assert!(second.is_unavailable(), "{second}");
        assert!(second.to_string().contains("cooldown"), "{second}");
        assert_eq!(hub.connections(), 1);
    }

    #[tokio::test]
    async fn a_dead_endpoint_is_unavailable_rather_than_a_hang() {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);
        let client = HubCacheClient::new(HubClientConfig {
            endpoint: addr.to_string(),
            timeout: Duration::from_secs(5),
            cooldown: Duration::from_secs(60),
            ..HubClientConfig::default()
        });

        let err = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("nothing is listening");

        assert!(err.is_unavailable(), "{err}");
    }

    #[tokio::test]
    async fn a_success_without_a_local_file_is_a_protocol_error() {
        let hub =
            ScriptedHub::cache_aside(|_| Reaction::Now(read_result(SUCCESS, Some(51), None))).await;
        let client = hub.default_client();

        let err = client
            .open_for_read("k", "s3", "bin")
            .await
            .expect_err("success without a path is impossible");

        assert!(matches!(err, HubError::Protocol(_)), "{err}");
        // The unusable lease is released rather than left pinning the entry.
        client.quiesce().await;
        assert_eq!(hub.closed(), vec![51]);
    }

    #[test]
    fn the_default_configuration_targets_the_hub_default_port() {
        let config = HubClientConfig::default();
        assert_eq!(config.endpoint, crate::DEFAULT_HUB_ENDPOINT);
        assert_eq!(config.client_name, "ovstorage");
    }

    #[tokio::test]
    async fn a_client_is_cheap_to_clone_and_shares_one_connection() {
        let hub =
            ScriptedHub::cache_aside(|_| Reaction::Now(read_result(NOT_FOUND, None, None))).await;
        let client = hub.default_client();
        let clone = client.clone();

        client.open_for_read("a", "s3", "bin").await.expect("opens");
        clone.open_for_read("b", "s3", "bin").await.expect("opens");

        assert_eq!(hub.connections(), 1);
    }

    /// Drives real I/O while keeping paused Tokio time from auto-advancing.
    /// A wall-clock bound still catches an operation that cannot finish.
    async fn without_advancing_time<T>(
        what: &str,
        future: impl std::future::Future<Output = T>,
    ) -> T {
        let started = std::time::Instant::now();
        tokio::pin!(future);
        loop {
            assert!(
                started.elapsed() < Duration::from_secs(5),
                "timed out waiting for {what}"
            );
            tokio::select! {
                biased;
                result = &mut future => return result,
                () = tokio::task::yield_now() => {}
            }
        }
    }

    /// Observes an event without spending the deadline the test will expire.
    async fn observe_without_advancing_time(what: &str, mut ready: impl FnMut() -> bool) {
        without_advancing_time(what, async {
            while !ready() {
                tokio::task::yield_now().await;
            }
        })
        .await;
    }

    /// Polls `ready` for up to five seconds.
    async fn eventually(what: &str, mut ready: impl FnMut() -> bool) {
        for _ in 0..5_000 {
            if ready() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("timed out waiting for {what}");
    }

    /// The id of the first Remove the hub received.
    fn remove_request_id(hub: &ScriptedHub) -> u64 {
        hub.requests()
            .iter()
            .find(|request| param_name(request) == "remove")
            .expect("a Remove reached the hub")
            .request_id
    }

    /// A hub that answers handshakes but nothing else, and never closes a
    /// socket, costs nothing once each timed-out connection ends: with no
    /// removal waiting on it, the client closes the socket and its task
    /// ends. Dropping the client does the same for its live connection.
    #[tokio::test(start_paused = true)]
    async fn repeated_silent_connections_are_closed_and_their_tasks_end() {
        let hub = ScriptedHub::cache_aside(|_| Reaction::Silent).await;
        hub.state.linger.store(true, Ordering::SeqCst);
        let deadline = Duration::from_millis(60);
        let client = hub.client(deadline, Duration::ZERO);
        let tasks = client.shared.connection_tasks.clone();
        for attempt in 1..=5 {
            let call = {
                let client = client.clone();
                tokio::spawn(async move { client.open_for_read("k", "s3", "bin").await })
            };
            observe_without_advancing_time("the open to reach the hub", || {
                hub.opens(false).len() == attempt
            })
            .await;
            tokio::time::advance(deadline).await;
            let err = without_advancing_time("the silent open to expire", call)
                .await
                .expect("the caller completes")
                .expect_err("the silent hub times out");
            assert!(err.is_unavailable(), "{err}");
        }
        observe_without_advancing_time("every timed-out connection task to end", || {
            tasks.load(Ordering::SeqCst) == 0
        })
        .await;
        assert_eq!(hub.connections(), 5, "every attempt dialled");
        assert_eq!(client.shared.settling_connections.load(Ordering::SeqCst), 0);

        without_advancing_time("the handshake to complete", client.reconnect())
            .await
            .expect("the handshake is answered");
        assert_eq!(tasks.load(Ordering::SeqCst), 1);
        drop(client);
        observe_without_advancing_time("the live connection's task to end", || {
            tasks.load(Ordering::SeqCst) == 0
        })
        .await;
    }

    /// A Remove the hub leaves unanswered keeps its ended connection open,
    /// even past the client's drop, until the hub answers it; meanwhile the
    /// client dials nothing more. The late answer settles the removal and
    /// the connection closes.
    #[tokio::test(start_paused = true)]
    async fn an_unsettled_removal_holds_its_connection_and_bounds_further_dials() {
        let hub = ScriptedHub::cache_aside(|params| match params {
            WireParams::CacheAsideOpenForRead(_) => {
                Reaction::Now(read_result(SUCCESS, Some(7), Some("/cache/k.bin")))
            }
            _ => Reaction::Silent,
        })
        .await;
        hub.state.linger.store(true, Ordering::SeqCst);
        hub.state.silent_removes.store(true, Ordering::SeqCst);
        let deadline = Duration::from_millis(60);
        let client = hub.client(deadline, Duration::ZERO);
        let tasks = client.shared.connection_tasks.clone();
        let settling = client.shared.settling_connections.clone();
        let ReadOpen::Opened(handle) =
            without_advancing_time("the healthy open", client.open_for_read("k", "s3", "bin"))
                .await
                .unwrap()
        else {
            panic!("the open succeeds");
        };
        let mut submitted = handle.submit_remove().unwrap();
        observe_without_advancing_time("the Remove to reach the hub", || hub.removed() == vec![7])
            .await;
        tokio::time::advance(deadline).await;
        let err = without_advancing_time("the silent Remove to expire", submitted.outcome())
            .await
            .expect_err("the Remove times out");
        assert!(err.is_unavailable(), "{err}");
        observe_without_advancing_time("the ended connection to be held", || {
            settling.load(Ordering::SeqCst) == 1
        })
        .await;

        for _ in 0..3 {
            let refused = client.reconnect().await.expect_err("no further dial");
            assert!(
                refused.to_string().contains("unsettled removal"),
                "{refused}"
            );
        }
        assert_eq!(hub.connections(), 1);
        drop(client);
        tokio::time::advance(Duration::from_millis(50)).await;
        assert_eq!(tasks.load(Ordering::SeqCst), 1, "held for the removal");

        hub.respond(
            remove_request_id(&hub),
            WireResult::CacheAsideRemove(proto::CacheAsideRemoveResult {
                result_code: SUCCESS,
            }),
        );
        let settlement =
            without_advancing_time("the late answer to settle the removal", submitted.settled())
                .await;
        assert_eq!(settlement, Settlement::HubDone);
        observe_without_advancing_time("the held connection to close", || {
            tasks.load(Ordering::SeqCst) == 0
        })
        .await;
        assert_eq!(settling.load(Ordering::SeqCst), 0);
    }

    /// A removal's sender that stops caring releases the connection held for
    /// it, and the client dials again.
    #[tokio::test(start_paused = true)]
    async fn an_abandoned_unsettled_removal_releases_its_connection() {
        let hub = ScriptedHub::cache_aside(|params| match params {
            WireParams::CacheAsideOpenForRead(_) => {
                Reaction::Now(read_result(SUCCESS, Some(7), Some("/cache/k.bin")))
            }
            _ => Reaction::Silent,
        })
        .await;
        hub.state.linger.store(true, Ordering::SeqCst);
        hub.state.silent_removes.store(true, Ordering::SeqCst);
        let deadline = Duration::from_millis(60);
        let client = hub.client(deadline, Duration::ZERO);
        let tasks = client.shared.connection_tasks.clone();
        let ReadOpen::Opened(handle) =
            without_advancing_time("the healthy open", client.open_for_read("k", "s3", "bin"))
                .await
                .unwrap()
        else {
            panic!("the open succeeds");
        };
        let mut submitted = handle.submit_remove().unwrap();
        observe_without_advancing_time("the Remove to reach the hub", || hub.removed() == vec![7])
            .await;
        tokio::time::advance(deadline).await;
        let err = without_advancing_time("the silent Remove to expire", submitted.outcome())
            .await
            .expect_err("the Remove times out");
        assert!(err.is_unavailable(), "{err}");
        observe_without_advancing_time("the ended connection to be held", || {
            client.shared.settling_connections.load(Ordering::SeqCst) == 1
        })
        .await;

        drop(submitted);
        observe_without_advancing_time("the held connection to close", || {
            tasks.load(Ordering::SeqCst) == 0
        })
        .await;
        without_advancing_time("the healthy reconnect", client.reconnect())
            .await
            .expect("the client dials again");
        assert_eq!(hub.connections(), 2);
    }

    /// A hub that grants one read lease, leaves every Remove unanswered and
    /// keeps its sockets open, with a client whose deadline is `timeout`.
    async fn hub_holding_removes(timeout: Duration) -> (ScriptedHub, HubCacheClient) {
        let hub = ScriptedHub::cache_aside(|params| match params {
            WireParams::CacheAsideOpenForRead(open) if open.key == "k" => {
                Reaction::Now(read_result(SUCCESS, Some(7), Some("/cache/k.bin")))
            }
            _ => Reaction::Silent,
        })
        .await;
        hub.state.linger.store(true, Ordering::SeqCst);
        hub.state.silent_removes.store(true, Ordering::SeqCst);
        let client = hub.client(timeout, Duration::ZERO);
        (hub, client)
    }

    /// A response the client cannot decode ends the conversation, but it is
    /// not the hub being done with a Remove it holds: the removal stays
    /// unsettled and its connection held, whatever else the hub sends, until
    /// the hub closes its end.
    #[tokio::test]
    async fn an_undecodable_response_leaves_a_removal_unsettled_until_the_hub_closes() {
        let (hub, client) = hub_holding_removes(Duration::from_secs(5)).await;
        let tasks = client.shared.connection_tasks.clone();
        let settling = client.shared.settling_connections.clone();
        let ReadOpen::Opened(handle) = client.open_for_read("k", "s3", "bin").await.unwrap() else {
            panic!("the open succeeds");
        };
        let mut submitted = handle.submit_remove().unwrap();
        hub.wait_for("the Remove to reach the hub", |hub| {
            hub.removed() == vec![7]
        })
        .await;

        // A one-byte body that is a truncated protobuf field key.
        hub.send_raw(&[0, 0, 0, 1, 0xff]);
        let err = submitted.outcome().await.expect_err("the connection ended");
        assert!(err.is_unavailable(), "{err}");
        assert!(err.to_string().contains("decode"), "{err}");
        eventually("the ended connection to be held", || {
            settling.load(Ordering::SeqCst) == 1
        })
        .await;

        let settled = submitted.settled();
        tokio::pin!(settled);
        // Whatever follows is discarded, not decoded: neither a second
        // malformed frame nor bytes shaped like this Remove's answer settle.
        hub.send_raw(&[0xff; 64]);
        hub.respond(
            remove_request_id(&hub),
            WireResult::CacheAsideRemove(proto::CacheAsideRemoveResult {
                result_code: SUCCESS,
            }),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(200), &mut settled)
                .await
                .is_err(),
            "the hub still holds the connection and the Remove"
        );
        assert_eq!(tasks.load(Ordering::SeqCst), 1, "held for the removal");
        let refused = client.reconnect().await.expect_err("no further dial");
        assert!(
            refused.to_string().contains("unsettled removal"),
            "{refused}"
        );

        hub.state.linger.store(false, Ordering::SeqCst);
        let settlement = tokio::time::timeout(Duration::from_secs(5), settled)
            .await
            .expect("the hub closing its end settles the removal");
        assert_eq!(settlement, Settlement::HubDone);
        eventually("the held connection to close", || {
            tasks.load(Ordering::SeqCst) == 0
        })
        .await;
        assert_eq!(settling.load(Ordering::SeqCst), 0);
    }

    /// A removal whose connection task is lost with its runtime, before the
    /// hub answered or closed, is not settled: nothing observed the hub
    /// being done with it.
    #[tokio::test]
    async fn a_removal_whose_connection_task_is_lost_is_reported_unknown() {
        let (hub, client) = hub_holding_removes(Duration::from_secs(5)).await;
        let survivor = client.clone();
        let tasks = client.shared.connection_tasks.clone();
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        // The connection task and the request's watchdog live on `runtime`.
        let submitted = runtime
            .spawn(async move {
                let ReadOpen::Opened(handle) =
                    client.open_for_read("k", "s3", "bin").await.unwrap()
                else {
                    panic!("the open succeeds");
                };
                handle.submit_remove().unwrap()
            })
            .await
            .unwrap();
        hub.wait_for("the Remove to reach the hub", |hub| {
            hub.removed() == vec![7]
        })
        .await;

        runtime.shutdown_background();
        let settlement = tokio::time::timeout(Duration::from_secs(5), submitted.settled())
            .await
            .expect("the lost connection ends the wait");
        assert_eq!(settlement, Settlement::Unknown);

        // The lost task left nothing behind: a clone on another runtime
        // dials a new connection.
        eventually("the lost connection's task to be released", || {
            tasks.load(Ordering::SeqCst) == 0
        })
        .await;
        survivor
            .reconnect()
            .await
            .expect("the surviving clone dials again");
        assert_eq!(hub.connections(), 2);
    }

    /// A runtime that stops while an ended connection is held for an
    /// unsettled removal gives the held place back: a surviving clone dials
    /// again, and the removal is reported unknown, not done.
    #[tokio::test(start_paused = true)]
    async fn a_held_connection_lost_with_its_runtime_releases_its_place() {
        let deadline = Duration::from_millis(60);
        let (hub, client) = hub_holding_removes(deadline).await;
        let survivor = client.clone();
        let tasks = client.shared.connection_tasks.clone();
        let settling = client.shared.settling_connections.clone();
        let state = hub.state.clone();
        let held = settling.clone();
        let (prepared, preparation) = tokio::sync::oneshot::channel();
        let setup = std::thread::Builder::new()
            .name("ovs-held-hub".into())
            .spawn(move || {
                let runtime = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .start_paused(true)
                    .build()
                    .unwrap();
                let (submitted, now) = runtime.block_on(async move {
                    let ReadOpen::Opened(handle) = without_advancing_time(
                        "the healthy open",
                        client.open_for_read("k", "s3", "bin"),
                    )
                    .await
                    .unwrap() else {
                        panic!("the open succeeds");
                    };
                    let mut submitted = handle.submit_remove().unwrap();
                    observe_without_advancing_time("the Remove to reach the hub", || {
                        lock(&state.requests)
                            .iter()
                            .any(|request| param_name(request) == "remove")
                    })
                    .await;
                    tokio::time::advance(deadline).await;
                    let err =
                        without_advancing_time("the silent Remove to expire", submitted.outcome())
                            .await
                            .expect_err("the Remove times out");
                    assert!(err.is_unavailable(), "{err}");
                    observe_without_advancing_time("the ended connection to be held", || {
                        held.load(Ordering::SeqCst) == 1
                    })
                    .await;
                    (submitted, tokio::time::Instant::now())
                });
                assert!(prepared.send((runtime, submitted, now)).is_ok());
            })
            .expect("failed to spawn thread");
        let (runtime, submitted, now) = without_advancing_time("the held removal", preparation)
            .await
            .expect("the helper prepares the held removal");
        setup.join().expect("the runtime setup completes");
        // Both runtimes compare the client's shared cooldown against this instant.
        tokio::time::advance(now.saturating_duration_since(tokio::time::Instant::now())).await;
        let refused = survivor.reconnect().await.expect_err("no further dial");
        assert!(
            refused.to_string().contains("unsettled removal"),
            "{refused}"
        );

        runtime.shutdown_background();
        observe_without_advancing_time("the held place to be given back", || {
            settling.load(Ordering::SeqCst) == 0 && tasks.load(Ordering::SeqCst) == 0
        })
        .await;
        let settlement =
            without_advancing_time("the lost connection to end the wait", submitted.settled())
                .await;
        assert_eq!(settlement, Settlement::Unknown);
        without_advancing_time("the healthy reconnect", survivor.reconnect())
            .await
            .expect("the surviving clone dials again");
        assert_eq!(hub.connections(), 2);
    }

    /// A connection held for an unsettled removal is counted before its loss
    /// can be seen, so a caller that reconnects the instant it learns of the
    /// loss is refused: the bound on held connections has no window between
    /// one connection ending and its being counted. The unanswered opens
    /// make failing the connection's requests slow, so a count taken only
    /// after that step would be seen missing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_held_connection_is_counted_before_its_loss_is_published() {
        const UNANSWERED_OPENS: usize = 3_500;
        let (hub, client) = hub_holding_removes(Duration::from_millis(500)).await;
        let settling = client.shared.settling_connections.clone();
        let ReadOpen::Opened(handle) = client.open_for_read("k", "s3", "bin").await.unwrap() else {
            panic!("the open succeeds");
        };
        let submitted = handle.submit_remove().unwrap();
        let opens: Vec<_> = (0..UNANSWERED_OPENS)
            .map(|index| {
                let client = client.clone();
                tokio::spawn(async move {
                    client
                        .open_for_read(&format!("o{index}"), "s3", "bin")
                        .await
                })
            })
            .collect();

        // An OS thread watches for the loss without yielding to anything,
        // and reconnects the moment it is published.
        let losses = client.connection_losses();
        let runtime = tokio::runtime::Handle::current();
        let observer = {
            let client = client.clone();
            let settling = settling.clone();
            std::thread::spawn(move || {
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while *losses.borrow() == 0 {
                    assert!(std::time::Instant::now() < deadline, "no connection loss");
                    std::hint::spin_loop();
                }
                let held = settling.load(Ordering::SeqCst);
                (held, runtime.block_on(client.reconnect()))
            })
        };
        let (held, reconnect) = tokio::task::spawn_blocking(move || observer.join().unwrap())
            .await
            .unwrap();

        assert_eq!(held, 1, "counted when the loss was published");
        let refused = reconnect.expect_err("no dial past the bound");
        assert!(
            refused.to_string().contains("unsettled removal"),
            "{refused}"
        );
        assert_eq!(hub.connections(), 1);
        assert_eq!(settling.load(Ordering::SeqCst), 1);
        for open in opens {
            assert!(open.await.unwrap().is_err(), "failed with the connection");
        }
        drop(submitted);
    }
}
