// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! One `warn` when a backend connection parks.
//!
//! A connection that parks in [`ConnectionAuthState::AwaitingAuth`] or
//! [`ConnectionAuthState::AuthFailed`] serves nothing until it is repaired,
//! and a client only sees `NoRoute`. [`spawn_parked_connection_logger`]
//! follows the broker's connection snapshot and update stream and logs, on the
//! `ovstorage.broker.connections` target, once per connection each time it
//! enters a parked state: its id, owning target, backend kind, state, reason
//! and last error code. A connection is identified by its `(owning_target,
//! id)` pair, since an id alone need not be unique across the layer graph. A
//! connection that leaves the parked state is forgotten, so parking again logs
//! again. A removal names only the id, so every parked connection with that id
//! becomes unconfirmed: a later `Added` for one of them logs again (it is a new
//! connection), a later `Updated` logs only when its parked state differs from
//! the one last logged, and the next snapshot forgets them. While an update
//! stream stays open and such connections are set aside, the logger re-reads
//! the snapshot every `RESCAN_INTERVAL`: it forgets those the snapshot no
//! longer lists and tracks those it still lists as parked again with the state
//! last logged, so removed connections are not kept indefinitely and the
//! rescan stops once every set-aside connection is resolved.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt as _;
use ovstorage::{Connection, ConnectionAuthState, ConnectionChange, Extensions, Layer as _};

use crate::grpc::BrokerHandle;

/// The `tracing` target of the parked-connection warning.
pub(crate) const PARKED_LOG_TARGET: &str = "ovstorage.broker.connections";

/// How often the logger re-reads the snapshot when the Stack offers no update
/// stream or set-aside connections need reconciling, and checks whether a reload swapped the broker while one is open.
const RESCAN_INTERVAL: Duration = Duration::from_secs(30);
const RELOAD_CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// The parked state a connection is in, or `None` when it is not parked.
fn parked_state(connection: &Connection) -> Option<&'static str> {
    match connection.auth_state {
        ConnectionAuthState::AwaitingAuth { .. } => Some("awaiting_auth"),
        ConnectionAuthState::AuthFailed { .. } => Some("auth_failed"),
        ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous => None,
    }
}

/// A connection's identity in the graph: its owning target and id.
type ConnectionKey = (Option<String>, String);

fn key_of(connection: &Connection) -> ConnectionKey {
    (connection.owning_target.clone(), connection.id.0.clone())
}

/// Connections currently parked, by [`ConnectionKey`], with the state last
/// logged for each.
#[derive(Default)]
pub(crate) struct ParkedConnections {
    parked: HashMap<ConnectionKey, &'static str>,
    /// Parked connections that shared an id with a removal, with the state last
    /// logged for each; see the module docs.
    unconfirmed: HashMap<ConnectionKey, &'static str>,
}

impl ParkedConnections {
    /// Apply one change; warn for every connection that newly parks.
    pub(crate) fn apply(&mut self, change: &ConnectionChange) {
        match change {
            ConnectionChange::Added(connection) => {
                // A new connection: forget any state logged for its key, even
                // one a rescan moved back to `parked` before this `Added` was
                // applied, so a parked `Added` always warns.
                let key = key_of(connection);
                self.unconfirmed.remove(&key);
                self.parked.remove(&key);
                self.observe(connection);
            }
            ConnectionChange::Updated(connection) => {
                // An update for a connection that only shared the removed id:
                // it was not removed, so compare with the state last logged.
                let key = key_of(connection);
                if let Some(state) = self.unconfirmed.remove(&key) {
                    self.parked.entry(key).or_insert(state);
                }
                self.observe(connection);
            }
            // A removal names only the id, not the owning target: set aside
            // every parked connection with it until it is confirmed.
            ConnectionChange::Removed { id } => {
                let removed: Vec<ConnectionKey> = self
                    .parked
                    .keys()
                    .filter(|(_, parked_id)| *parked_id == id.0)
                    .cloned()
                    .collect();
                for key in removed {
                    if let Some(state) = self.parked.remove(&key) {
                        self.unconfirmed.insert(key, state);
                    }
                }
            }
            ConnectionChange::Snapshot(connections) => self.snapshot(connections),
        }
    }

    /// Whether any connection is set aside after a removal by id.
    fn has_unconfirmed(&self) -> bool {
        !self.unconfirmed.is_empty()
    }

    /// Resolve every set-aside connection against a fresh snapshot: forget
    /// those it no longer lists and track those it still lists as parked again
    /// with the state last logged for each, so a later `Updated` still
    /// compares against it. Unlike [`Self::snapshot`] this neither logs nor
    /// changes tracked connections, since the open update stream stays
    /// authoritative for them.
    pub(crate) fn reconcile_unconfirmed(&mut self, connections: &[Connection]) {
        for ((target, id), state) in std::mem::take(&mut self.unconfirmed) {
            let listed = connections
                .iter()
                .any(|connection| connection.id.0 == id && connection.owning_target == target);
            if listed {
                self.parked.entry((target, id)).or_insert(state);
            }
        }
    }

    /// Replace the known set with a full snapshot.
    pub(crate) fn snapshot(&mut self, connections: &[Connection]) {
        self.unconfirmed.clear();
        self.parked.retain(|(target, id), _| {
            connections
                .iter()
                .any(|connection| connection.id.0 == *id && connection.owning_target == *target)
        });
        for connection in connections {
            self.observe(connection);
        }
    }

    fn observe(&mut self, connection: &Connection) {
        let key = key_of(connection);
        let Some(state) = parked_state(connection) else {
            self.parked.remove(&key);
            return;
        };
        if self.parked.insert(key, state) == Some(state) {
            return;
        }
        let (reason, last_error_code, last_error, attempts) = match &connection.auth_state {
            ConnectionAuthState::AwaitingAuth {
                reason,
                last_attempt,
            } => {
                let error = last_attempt.as_ref().and_then(|a| a.error.as_ref());
                (
                    format!("{reason:?}"),
                    error.map(|e| format!("{:?}", e.code())),
                    error.map(|e| e.message().to_owned()),
                    None,
                )
            }
            ConnectionAuthState::AuthFailed { error, attempts } => (
                String::new(),
                Some(format!("{:?}", error.code())),
                Some(error.message().to_owned()),
                Some(*attempts),
            ),
            _ => return,
        };
        tracing::warn!(
            target: PARKED_LOG_TARGET,
            connection_id = %connection.id.0,
            owning_target = connection.owning_target.as_deref().unwrap_or(""),
            backend_kind = %connection.backend_kind,
            display_name = %connection.display_name,
            state,
            reason = %reason,
            last_error_code = last_error_code.as_deref().unwrap_or(""),
            last_error = last_error.as_deref().unwrap_or(""),
            attempts,
            "backend connection parked"
        );
    }
}

/// Follow the current broker's connections and warn once per parking; see the
/// module docs. Follows a SIGHUP reload by resubscribing to the replacement
/// broker's Stack. The task runs until aborted.
pub fn spawn_parked_connection_logger(handle: BrokerHandle) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut tracker = ParkedConnections::default();
        loop {
            let broker = handle.load_full();
            let listed = broker
                .health_stack
                .list_connections(&Extensions::new(), None)
                .await;
            let mut updates = match listed {
                Ok((snapshot, updates)) => {
                    tracker.snapshot(&snapshot.connections);
                    updates
                }
                Err(error) => {
                    tracing::debug!(
                        target: PARKED_LOG_TARGET,
                        error = %error,
                        "listing connections for parked-state logging failed"
                    );
                    None
                }
            };
            let Some(stream) = updates.as_mut() else {
                tokio::time::sleep(RESCAN_INTERVAL).await;
                continue;
            };
            let mut reload_check = tokio::time::interval(RELOAD_CHECK_INTERVAL);
            let mut reconcile = tokio::time::interval_at(
                tokio::time::Instant::now() + RESCAN_INTERVAL,
                RESCAN_INTERVAL,
            );
            loop {
                tokio::select! {
                    change = stream.next() => match change {
                        Some(Ok(change)) => tracker.apply(&change),
                        // A stream error or end: list afresh.
                        Some(Err(_)) | None => break,
                    },
                    _ = reload_check.tick() => {
                        if !Arc::ptr_eq(&broker, &handle.load_full()) {
                            break;
                        }
                    }
                    _ = reconcile.tick(), if tracker.has_unconfirmed() => {
                        // Only the snapshot is needed; the fresh stream is
                        // dropped and the open one keeps being followed.
                        if let Ok((snapshot, _)) = broker
                            .health_stack
                            .list_connections(&Extensions::new(), None)
                            .await
                        {
                            tracker.reconcile_unconfirmed(&snapshot.connections);
                        }
                    }
                }
            }
            // Avoid a hot loop against a stream that ends immediately.
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage::{
        AuthAttempt, AuthReason, Capabilities, ConnectionId, ConnectionSource, Error, ErrorCode,
        UserMetadata,
    };
    use std::time::SystemTime;

    fn connection(id: &str, auth_state: ConnectionAuthState) -> Connection {
        owned_connection(None, id, auth_state)
    }

    fn owned_connection(
        target: Option<&str>,
        id: &str,
        auth_state: ConnectionAuthState,
    ) -> Connection {
        Connection {
            id: ConnectionId(id.into()),
            backend_kind: "s3".into(),
            display_name: id.into(),
            source: ConnectionSource::Runtime { persisted: false },
            capabilities: Capabilities::empty(),
            current_addresses: Vec::new(),
            auth_state,
            last_probed: None,
            user_metadata: UserMetadata::new(),
            owning_target: target.map(str::to_owned),
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    fn awaiting() -> ConnectionAuthState {
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            last_attempt: Some(AuthAttempt {
                at: SystemTime::now(),
                error: Some(Error::new(ErrorCode::Transient, "connect refused")),
            }),
        }
    }

    fn warns(
        events: &[ovstorage_test_log::CapturedEvent],
    ) -> Vec<&ovstorage_test_log::CapturedEvent> {
        events
            .iter()
            .filter(|e| e.target() == PARKED_LOG_TARGET && e.level() == tracing::Level::WARN)
            .collect()
    }

    #[test]
    fn parking_warns_once_with_state_and_last_error_code() {
        let mut tracker = ParkedConnections::default();
        let ((), events) = ovstorage_test_log::capture(|| {
            tracker.snapshot(&[
                connection("a", awaiting()),
                connection("ok", ConnectionAuthState::Anonymous),
            ]);
            // Still parked in the same state: no second warning.
            tracker.apply(&ConnectionChange::Updated(connection("a", awaiting())));
            tracker.snapshot(&[connection("a", awaiting())]);
        });
        let warns = warns(&events);
        assert_eq!(warns.len(), 1, "{events:?}");
        assert_eq!(warns[0].field_text("connection_id"), Some("a"));
        assert_eq!(warns[0].field_text("state"), Some("awaiting_auth"));
        assert_eq!(warns[0].field_text("reason"), Some("BackendUnreachable"));
        assert_eq!(warns[0].field_text("last_error_code"), Some("Transient"));
    }

    #[test]
    fn a_new_parked_state_or_reparking_warns_again() {
        let mut tracker = ParkedConnections::default();
        let ((), events) = ovstorage_test_log::capture(|| {
            tracker.apply(&ConnectionChange::Added(connection("a", awaiting())));
            tracker.apply(&ConnectionChange::Updated(connection(
                "a",
                ConnectionAuthState::AuthFailed {
                    error: Error::new(ErrorCode::AuthRequired, "token refused"),
                    attempts: 3,
                },
            )));
            tracker.apply(&ConnectionChange::Updated(connection(
                "a",
                ConnectionAuthState::Authenticated {
                    last_authenticated_at: SystemTime::now(),
                    expires_at: None,
                },
            )));
            tracker.apply(&ConnectionChange::Updated(connection("a", awaiting())));
            tracker.apply(&ConnectionChange::Removed {
                id: ConnectionId("a".into()),
            });
            tracker.apply(&ConnectionChange::Added(connection("a", awaiting())));
        });
        let states: Vec<_> = warns(&events)
            .iter()
            .map(|e| e.field_text("state").unwrap().to_owned())
            .collect();
        assert_eq!(
            states,
            [
                "awaiting_auth",
                "auth_failed",
                "awaiting_auth",
                "awaiting_auth"
            ]
        );
        let failed = &warns(&events)[1];
        assert_eq!(failed.field_text("last_error_code"), Some("AuthRequired"));
        assert_eq!(failed.field("attempts"), Some("3"));
    }

    fn auth_failed() -> ConnectionAuthState {
        ConnectionAuthState::AuthFailed {
            error: Error::new(ErrorCode::AuthRequired, "token refused"),
            attempts: 1,
        }
    }

    /// Two backends reporting the same connection id are distinct connections:
    /// each warns once for its own parking, and neither re-warns while its
    /// state is unchanged.
    #[test]
    fn same_id_under_two_targets_are_tracked_apart() {
        let mut tracker = ParkedConnections::default();
        let ((), events) = ovstorage_test_log::capture(|| {
            tracker.snapshot(&[
                owned_connection(Some("s3_a"), "c", awaiting()),
                owned_connection(Some("s3_b"), "c", awaiting()),
            ]);
            tracker.snapshot(&[
                owned_connection(Some("s3_a"), "c", awaiting()),
                owned_connection(Some("s3_b"), "c", auth_failed()),
            ]);
            tracker.snapshot(&[
                owned_connection(Some("s3_a"), "c", awaiting()),
                owned_connection(Some("s3_b"), "c", auth_failed()),
            ]);
            // A removal by id sets both aside; a following snapshot forgets
            // them, so one it still holds parked logs again.
            tracker.apply(&ConnectionChange::Removed {
                id: ConnectionId("c".into()),
            });
            tracker.snapshot(&[owned_connection(Some("s3_a"), "c", awaiting())]);
        });
        let logged: Vec<_> = warns(&events)
            .iter()
            .map(|e| {
                (
                    e.field_text("owning_target").unwrap().to_owned(),
                    e.field_text("state").unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            logged,
            [
                ("s3_a".to_owned(), "awaiting_auth".to_owned()),
                ("s3_b".to_owned(), "awaiting_auth".to_owned()),
                ("s3_b".to_owned(), "auth_failed".to_owned()),
                ("s3_a".to_owned(), "awaiting_auth".to_owned()),
            ]
        );
    }

    /// Removing one target's connection does not re-warn for another
    /// target's parked connection with the same id while its state is
    /// unchanged; a changed state or a re-added connection still warns.
    #[test]
    fn removal_by_shared_id_does_not_rewarn_the_other_target() {
        let mut tracker = ParkedConnections::default();
        let ((), events) = ovstorage_test_log::capture(|| {
            tracker.snapshot(&[
                owned_connection(Some("s3_a"), "c", awaiting()),
                owned_connection(Some("s3_b"), "c", awaiting()),
            ]);
            tracker.apply(&ConnectionChange::Removed {
                id: ConnectionId("c".into()),
            });
            // `s3_b`'s `c` was not removed and is still in the logged state.
            tracker.apply(&ConnectionChange::Updated(owned_connection(
                Some("s3_b"),
                "c",
                awaiting(),
            )));
            // Its state then changes: warn.
            tracker.apply(&ConnectionChange::Updated(owned_connection(
                Some("s3_b"),
                "c",
                auth_failed(),
            )));
            // `s3_a`'s `c` comes back as a new connection: warn.
            tracker.apply(&ConnectionChange::Added(owned_connection(
                Some("s3_a"),
                "c",
                awaiting(),
            )));
        });
        let logged: Vec<_> = warns(&events)
            .iter()
            .map(|e| {
                (
                    e.field_text("owning_target").unwrap().to_owned(),
                    e.field_text("state").unwrap().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            logged,
            [
                ("s3_a".to_owned(), "awaiting_auth".to_owned()),
                ("s3_b".to_owned(), "awaiting_auth".to_owned()),
                ("s3_b".to_owned(), "auth_failed".to_owned()),
                ("s3_a".to_owned(), "awaiting_auth".to_owned()),
            ]
        );
    }

    #[test]
    fn reconcile_forgets_removed_unconfirmed_and_keeps_survivors() {
        let mut tracker = ParkedConnections::default();
        let ((), events) = ovstorage_test_log::capture(|| {
            tracker.apply(&ConnectionChange::Added(owned_connection(
                Some("s3_a"),
                "c",
                awaiting(),
            )));
            tracker.apply(&ConnectionChange::Added(owned_connection(
                Some("s3_b"),
                "c",
                awaiting(),
            )));
            tracker.apply(&ConnectionChange::Removed {
                id: ConnectionId("c".into()),
            });
            assert_eq!(tracker.unconfirmed.len(), 2);
            // The fresh snapshot lists only `s3_b`'s `c`.
            tracker.reconcile_unconfirmed(&[owned_connection(Some("s3_b"), "c", awaiting())]);
            // Every set-aside entry is resolved, so the rescan stops; the
            // survivor is tracked as parked again, `s3_a`'s is forgotten.
            assert!(!tracker.has_unconfirmed());
            assert_eq!(tracker.parked.len(), 1);
            assert_eq!(
                tracker
                    .parked
                    .get(&(Some("s3_b".to_owned()), "c".to_owned())),
                Some(&"awaiting_auth")
            );
            // The survivor keeps its last logged state: no second warning.
            tracker.apply(&ConnectionChange::Updated(owned_connection(
                Some("s3_b"),
                "c",
                awaiting(),
            )));
            assert!(!tracker.has_unconfirmed());
            // A changed parked state still warns.
            tracker.apply(&ConnectionChange::Updated(owned_connection(
                Some("s3_b"),
                "c",
                auth_failed(),
            )));
        });
        assert_eq!(warns(&events).len(), 3, "{events:?}");
    }

    /// A connection removed and re-added in the same parked state warns again
    /// even when a rescan lists the re-added connection, and so moves it back
    /// to `parked`, before its queued `Added` is applied.
    #[test]
    fn readded_connection_warns_even_after_reconcile_lists_it() {
        let mut tracker = ParkedConnections::default();
        let ((), events) = ovstorage_test_log::capture(|| {
            tracker.apply(&ConnectionChange::Added(owned_connection(
                Some("s3_a"),
                "c",
                awaiting(),
            )));
            tracker.apply(&ConnectionChange::Removed {
                id: ConnectionId("c".into()),
            });
            tracker.reconcile_unconfirmed(&[owned_connection(Some("s3_a"), "c", awaiting())]);
            tracker.apply(&ConnectionChange::Added(owned_connection(
                Some("s3_a"),
                "c",
                awaiting(),
            )));
        });
        assert_eq!(warns(&events).len(), 2, "{events:?}");
    }

    /// One scripted subscription: the snapshot, the changes the update stream
    /// then yields, and whether the stream stays open after them.
    type Subscription = (Vec<Connection>, Vec<ConnectionChange>, bool);

    /// A backend whose `list_connections` answers from a scripted sequence:
    /// each call takes the next `(snapshot, updates)` pair.
    struct ScriptedConnections {
        script: std::sync::Mutex<std::collections::VecDeque<Subscription>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl ovstorage::Layer for ScriptedConnections {
        fn name(&self) -> &str {
            "scripted"
        }

        fn descriptor(&self) -> ovstorage::LayerKindDescriptor {
            ovstorage::LayerKindDescriptor {
                kind: "scripted".into(),
                layer_type: ovstorage::LayerType::Backend,
                display_name: "scripted".into(),
                description: None,
                config_schema: Vec::new(),
                credential_schema: Vec::new(),
                credential_methods: Vec::new(),
                icon: None,
                accepts_connections: true,
                auth_capable: false,
                supports_user_metadata: false,
            }
        }

        async fn list_connections(
            &self,
            _cx: &Extensions,
            _cancel: Option<ovstorage::CancellationToken>,
        ) -> ovstorage::Result<(
            ovstorage::ConnectionSnapshot,
            Option<ovstorage::ConnectionUpdateStream>,
        )> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let next = self.script.lock().unwrap().pop_front();
            let (connections, changes, then_pend) = next.unwrap_or_default();
            let changes = futures::stream::iter(changes.into_iter().map(Ok));
            let updates: ovstorage::ConnectionUpdateStream = if then_pend {
                Box::pin(changes.chain(futures::stream::pending()))
            } else {
                Box::pin(changes)
            };
            Ok((
                ovstorage::ConnectionSnapshot {
                    connections,
                    updates: true,
                },
                Some(updates),
            ))
        }
    }

    /// The spawned logger subscribes through the broker's health Stack, warns
    /// for a parking delivered on the update stream, and lists afresh when the
    /// stream ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn spawned_logger_follows_the_health_stack_and_resubscribes() {
        let layer = Arc::new(ScriptedConnections {
            script: std::sync::Mutex::new(
                [
                    // First subscription: empty snapshot, one parking, then
                    // the stream ends.
                    (
                        Vec::new(),
                        vec![ConnectionChange::Updated(connection(
                            "spawned-a",
                            awaiting(),
                        ))],
                        false,
                    ),
                    // Resubscription: `spawned-a` still parked (no second
                    // warn), `spawned-b` newly parked; the stream then stays
                    // open.
                    (
                        vec![
                            connection("spawned-a", awaiting()),
                            connection("spawned-b", auth_failed()),
                        ],
                        Vec::new(),
                        true,
                    ),
                ]
                .into(),
            ),
            calls: Default::default(),
        });
        let stack = ovstorage::Stack::builder("scripted")
            .attach("scripted", layer.clone() as ovstorage::LayerHandle)
            .build()
            .await
            .unwrap();
        let handle = crate::grpc::broker_handle(crate::Broker::new(Arc::new(stack)));

        // `ProcessLogs` sees every thread, including other tests' trackers, so
        // only this fixture's connection ids count.
        let logs = ovstorage_test_log::ProcessLogs::start();
        let own_ids = || -> Vec<String> {
            logs.events()
                .iter()
                .filter(|e| e.target() == PARKED_LOG_TARGET && e.level() == tracing::Level::WARN)
                .filter_map(|e| e.field_text("connection_id"))
                .filter(|id| id.starts_with("spawned-"))
                .map(str::to_owned)
                .collect()
        };
        let task = spawn_parked_connection_logger(handle);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        let ids = loop {
            let ids = own_ids();
            if ids.len() >= 2 || tokio::time::Instant::now() > deadline {
                break ids;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        };
        // Let any duplicate warning surface before asserting.
        tokio::time::sleep(Duration::from_millis(100)).await;
        task.abort();
        assert_eq!(ids, ["spawned-a", "spawned-b"]);
        assert_eq!(own_ids(), ["spawned-a", "spawned-b"]);
        assert_eq!(layer.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
}
