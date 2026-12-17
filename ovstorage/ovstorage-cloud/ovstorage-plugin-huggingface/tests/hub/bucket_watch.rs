// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `watch_directory` on a Storage Bucket connection, through `HfLayer`,
//! against a scripted Hub that serves the bucket's change feed as a
//! response it keeps open ([`support::mock_events::EventsHub`]).
//!
//! The suite covers: how `add`, `update` and `delete` entries map onto
//! change events and what each event carries; the resume by cursor after a
//! stream ends and the `Lapsed` that follows a resume the Hub refuses or
//! does not confirm; the per-watch prefix and depth filter; the one stream
//! every watch of a connection shares; cancellation, removal and credential
//! rotation; and what a first open and a reopen answer for each refusal the
//! Hub can give.
//!
//! The rules every test follows:
//!
//! - Every pull is bounded ([`EVENT_WAIT`]) and every test body runs under
//!   [`TEST_BUDGET`]. A pull that runs out cancels its watch, so no thread
//!   stays parked in `next()`.
//! - An absence is asserted with a sentinel, never with a wait: after the
//!   point of interest the fixture writes a `changes` frame for a key the
//!   test names, and "nothing else was delivered" means the sentinel is the
//!   next item.
//! - A test that reopens the stream asserts the whole sequence of events
//!   requests ([`assert_event_queries`]), so a request the test did not
//!   script fails it.
//!
//! The watch's timers (the idle timeout, the wait for `ready`, the cursor's
//! window, the outage notice) are not waited for here; they are unit tests
//! on a paused clock. A reopen after a short session waits the reconnect
//! delay, about a second at first and doubling, so no test scripts more
//! than three of them.

use std::future::Future;
use std::time::{Duration, SystemTime};

use ovstorage_plugin::{
    CancellationToken, ChangeEvent, ChangeKind, ChangeStream, ConfigValue, Connection,
    ConnectionAuthState, ConnectionKey, ConnectionRequest, ErrorCode, Extensions, LayerHandle,
    ListOptions, ListRequest, ObjectInfo, ObjectKind, Request, Result,
    UpdateConnectionCredentialsRequest, WatchDirectoryOptions, WatchDirectoryRequest, address,
};
use ovstorage_plugin_test::ScriptedResponse;
use ovstorage_test_log::ThreadLogs;
use serde_json::json;

use crate::support;
use support::mock_events::{
    ENTRY_MTIME, ENTRY_SIZE, ENTRY_UPLOADED_AT, ENTRY_XET_HASH, EVENTS_PATH, EventQuery,
    EventsConn, EventsHub, INFO_PATH, TREE_PATH, WHOAMI_PATH, add, add_entry, changes_payload,
    delete, ping_payload, ready_payload, ready_without_cursor_payload, reconnect_payload,
    reset_payload, status_answer, update, update_cleared_mtime_entry, update_entry,
};
use support::mock_hub::{
    BUCKET_CONFIG, MockHub, add_connection, bucket_address, empty_layer, repo_address, repo_layer,
    timestamp, token_bundle,
};

/// The token the tokened connections are added with, and the bearer their
/// requests carry.
const TOKEN: &str = "hf_watch-token";
const BEARER: &str = "Bearer hf_watch-token";
/// The token a rotation installs.
const NEW_TOKEN: &str = "hf_watch-token-rotated";
const NEW_BEARER: &str = "Bearer hf_watch-token-rotated";

/// The bound of every pull and of every wait on the fixture.
const EVENT_WAIT: Duration = Duration::from_secs(30);
/// The bound of every test body.
const TEST_BUDGET: Duration = Duration::from_secs(120);
/// How long the client may take to close a connection it has dropped.
const CLOSE_WAIT: Duration = Duration::from_secs(10);

// === Harness ===

/// Run a test body under [`TEST_BUDGET`].
async fn within_budget<F: Future>(body: F) -> F::Output {
    tokio::time::timeout(TEST_BUDGET, body)
        .await
        .expect("the test ran past its budget")
}

fn connection_request(
    hub: &EventsHub,
    token: Option<&str>,
    extra_config: Vec<(&str, ConfigValue)>,
) -> ConnectionRequest {
    let mut config: std::collections::HashMap<String, ConfigValue> = BUCKET_CONFIG
        .iter()
        .map(|(key, value)| (key.to_string(), ConfigValue::String(value.to_string())))
        .collect();
    config.insert(
        "endpoint".into(),
        ConfigValue::String(hub.origin().to_string()),
    );
    for (key, value) in extra_config {
        config.insert(key.to_string(), value);
    }
    ConnectionRequest {
        backend_kind: "huggingface".into(),
        config,
        credentials: token.map(token_bundle).unwrap_or_default(),
        persist: false,
        display_name: None,
    }
}

/// A layer with one Storage Bucket connection to `acme/demo` against `hub`.
async fn connect(
    hub: &EventsHub,
    token: Option<&str>,
    extra_config: Vec<(&str, ConfigValue)>,
) -> (LayerHandle, Connection) {
    let layer = empty_layer().await;
    let connection = add_connection(&layer, connection_request(hub, token, extra_config))
        .await
        .expect("a bucket connection adds");
    (layer, connection)
}

/// A layer with one tokened bucket connection the Hub verified.
async fn tokened(hub: &EventsHub) -> (LayerHandle, Connection) {
    let (layer, connection) = connect(hub, Some(TOKEN), Vec::new()).await;
    assert!(
        matches!(
            connection.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ),
        "{:?}",
        connection.auth_state
    );
    assert_eq!(
        hub.wire(),
        vec![format!("GET {WHOAMI_PATH}")],
        "a tokened add spends exactly its verify"
    );
    (layer, connection)
}

fn recursive() -> WatchDirectoryOptions {
    WatchDirectoryOptions {
        recursive: true,
        ..WatchDirectoryOptions::default()
    }
}

fn one_level() -> WatchDirectoryOptions {
    WatchDirectoryOptions {
        recursive: false,
        ..WatchDirectoryOptions::default()
    }
}

/// What one bounded pull produced.
#[derive(Debug)]
enum Pulled {
    Item(Result<ChangeEvent>),
    /// The stream ended.
    End,
    /// Nothing arrived within the bound; the watch was cancelled to free the
    /// thread parked in `next()`.
    TimedOut,
}

/// One watch: its stream and the token that ends it. Dropping it cancels
/// the token and drops the stream.
struct Watch {
    stream: Option<ChangeStream>,
    cancel: CancellationToken,
}

impl Watch {
    fn new(stream: ChangeStream, cancel: CancellationToken) -> Self {
        Self {
            stream: Some(stream),
            cancel,
        }
    }

    /// Pull the next item, on a blocking thread, for at most `bound`. The
    /// stream is kept after it ends, so that dropping the watch is a step
    /// of its own.
    async fn pull(&mut self, bound: Duration) -> Pulled {
        let stream = self.stream.take().expect("the watch still has its stream");
        let mut pull = tokio::task::spawn_blocking(move || {
            let mut stream = stream;
            let item = stream.next();
            (stream, item)
        });
        match tokio::time::timeout(bound, &mut pull).await {
            Ok(joined) => {
                let (stream, item) = joined.expect("the blocking pull does not panic");
                self.stream = Some(stream);
                match item {
                    Some(item) => Pulled::Item(item),
                    None => Pulled::End,
                }
            }
            Err(_) => {
                self.cancel.cancel();
                if let Ok(Ok((stream, _))) = tokio::time::timeout(CLOSE_WAIT, &mut pull).await {
                    self.stream = Some(stream);
                }
                Pulled::TimedOut
            }
        }
    }

    /// The next item, which must be an event.
    #[track_caller]
    fn event(&mut self) -> impl Future<Output = ChangeEvent> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            match self.pull(EVENT_WAIT).await {
                Pulled::Item(Ok(event)) => event,
                other => panic!("{caller}: expected an event, got {other:?}"),
            }
        }
    }

    /// The next item, which must be an `Object` event of `kind` at `path`.
    #[track_caller]
    fn object(&mut self, path: &str, kind: ChangeKind) -> impl Future<Output = ChangeEvent> + '_ {
        let caller = std::panic::Location::caller();
        let expected = format!("hf://buckets/acme/demo/{path}");
        async move {
            let event = match self.pull(EVENT_WAIT).await {
                Pulled::Item(Ok(event)) => event,
                other => panic!("{caller}: expected {kind:?} {expected}, got {other:?}"),
            };
            match &event {
                ChangeEvent::Object {
                    address,
                    kind: got,
                    version,
                    ..
                } if address.as_str() == expected && *got == kind => {
                    assert_eq!(*version, None, "{caller}: a bucket keeps no versions");
                }
                other => panic!("{caller}: expected {kind:?} {expected}, got {other:?}"),
            }
            event
        }
    }

    #[track_caller]
    fn created(&mut self, path: &str) -> impl Future<Output = ChangeEvent> + '_ {
        self.object(path, ChangeKind::Created)
    }

    /// The next item, which must be `Lapsed`.
    #[track_caller]
    fn lapsed(&mut self) -> impl Future<Output = ()> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            match self.pull(EVENT_WAIT).await {
                Pulled::Item(Ok(ChangeEvent::Lapsed { since: None })) => {}
                other => panic!("{caller}: expected Lapsed, got {other:?}"),
            }
        }
    }

    /// The next item, which must be an error; its code is returned.
    #[track_caller]
    fn error(&mut self) -> impl Future<Output = ovstorage_plugin::Error> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            match self.pull(EVENT_WAIT).await {
                Pulled::Item(Err(error)) => error,
                other => panic!("{caller}: expected an error, got {other:?}"),
            }
        }
    }

    /// The stream must end within `bound`.
    #[track_caller]
    fn ended(&mut self, bound: Duration) -> impl Future<Output = ()> + '_ {
        let caller = std::panic::Location::caller();
        async move {
            match self.pull(bound).await {
                Pulled::End => {}
                other => panic!("{caller}: expected the end of the stream, got {other:?}"),
            }
        }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// The `watch_directory` call itself.
async fn watch_call(
    layer: &LayerHandle,
    prefix: ovstorage_plugin::Url,
    options: WatchDirectoryOptions,
    cancel: Option<CancellationToken>,
) -> Result<ChangeStream> {
    layer
        .watch_directory(
            Request::new(WatchDirectoryRequest { prefix, options }),
            cancel,
        )
        .await
}

/// Open the connection's first watch on `path`: the call is made, the
/// stream it opens is taken from `hub`, `script` writes to it, and the call
/// must then return a stream.
async fn open_with(
    hub: &EventsHub,
    layer: &LayerHandle,
    path: &str,
    options: WatchDirectoryOptions,
    script: impl FnOnce(&EventsConn),
) -> (Watch, EventsConn) {
    let cancel = CancellationToken::new();
    let call = watch_call(layer, bucket_address(path), options, Some(cancel.clone()));
    let scripted = async {
        let conn = hub.next_stream(EVENT_WAIT).await;
        script(&conn);
        conn
    };
    let (stream, conn) = tokio::join!(call, scripted);
    (Watch::new(stream.expect("the watch opens"), cancel), conn)
}

/// [`open_with`] a stream that answers `ready` with the cursor `c0`.
async fn open(
    hub: &EventsHub,
    layer: &LayerHandle,
    path: &str,
    options: WatchDirectoryOptions,
) -> (Watch, EventsConn) {
    open_with(hub, layer, path, options, |conn| {
        conn.ready("c0");
    })
    .await
}

/// Attach a further watch to a connection whose stream is already open.
async fn join(layer: &LayerHandle, path: &str, options: WatchDirectoryOptions) -> Watch {
    let cancel = CancellationToken::new();
    let stream = watch_call(layer, bucket_address(path), options, Some(cancel.clone()))
        .await
        .expect("a further watch attaches");
    Watch::new(stream, cancel)
}

/// The error a `watch_directory` call answers when the Hub gives its first
/// events request a fixed answer.
async fn open_refused(layer: &LayerHandle, path: &str) -> ovstorage_plugin::Error {
    match watch_call(layer, bucket_address(path), recursive(), None).await {
        Ok(_) => panic!("the watch must not open"),
        Err(error) => error,
    }
}

/// Write a sentinel frame for `key` to `conn` and require it to be the next
/// item of every watch in `watches`: nothing else was delivered before it.
#[track_caller]
fn sentinel<'a>(
    conn: &'a EventsConn,
    cursor: &'a str,
    key: &'a str,
    watches: Vec<&'a mut Watch>,
) -> impl Future<Output = ()> + 'a {
    let caller = std::panic::Location::caller();
    conn.changes(cursor, &[add(key)]);
    async move {
        for watch in watches {
            let expected = format!("hf://buckets/acme/demo/{key}");
            match watch.pull(EVENT_WAIT).await {
                Pulled::Item(Ok(ChangeEvent::Object {
                    address,
                    kind: ChangeKind::Created,
                    ..
                })) if address.as_str() == expected => {}
                other => panic!("{caller}: expected the sentinel {expected}, got {other:?}"),
            }
        }
    }
}

/// The events requests the Hub read, each as how it named its start.
#[track_caller]
fn assert_event_queries(hub: &EventsHub, expected: &[EventQuery]) {
    assert_eq!(
        hub.event_queries(),
        expected,
        "the events requests, in order: {:?}",
        hub.events_requests()
            .iter()
            .map(|request| request.request_line.clone())
            .collect::<Vec<_>>()
    );
}

fn cursor(value: &str) -> EventQuery {
    EventQuery::Cursor(value.to_string())
}

/// The `lapse_reason` of every `Lapsed` the watch logged, in order.
fn lapse_reasons(logs: &ThreadLogs) -> Vec<String> {
    logs.events_with("lapse_reason")
        .iter()
        .filter(|event| event.target() == "ovstorage.huggingface.watch")
        .filter_map(|event| event.field_text("lapse_reason").map(str::to_string))
        .collect()
}

/// The `replayed_entries` of every cursor resume that replayed something.
fn resumed_replays(logs: &ThreadLogs) -> Vec<String> {
    logs.events()
        .iter()
        .filter(|event| {
            event
                .field_text("message")
                .is_some_and(|message| message.contains("cursor_resumed"))
        })
        .filter_map(|event| event.field_text("replayed_entries").map(str::to_string))
        .collect()
}

fn fields(event: &ChangeEvent) -> (Option<String>, Option<u64>, Option<SystemTime>, SystemTime) {
    match event {
        ChangeEvent::Object {
            etag,
            size,
            mtime,
            at,
            ..
        } => (etag.clone(), *size, *mtime, *at),
        other => panic!("not an object event: {other:?}"),
    }
}

async fn list(layer: &LayerHandle, path: &str, options: ListOptions) -> Vec<ObjectInfo> {
    let stream = layer
        .list_stream(
            Request::new(ListRequest {
                prefix: bucket_address(path),
                options,
            }),
            None,
        )
        .await
        .expect("the listing opens");
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX)
        .await
        .expect("the listing completes")
}

async fn listed_auth_state(layer: &LayerHandle, connection: &Connection) -> ConnectionAuthState {
    let (snapshot, _) = layer
        .list_connections(&Extensions::default(), None)
        .await
        .expect("the connections list");
    snapshot
        .connections
        .iter()
        .find(|row| row.id == connection.id)
        .expect("the connection is listed")
        .auth_state
        .clone()
}

fn key_of(connection: &Connection) -> ConnectionKey {
    ConnectionKey {
        target: "huggingface".into(),
        id: connection.id.clone(),
    }
}

fn retry_after(seconds: &str) -> ScriptedResponse {
    status_answer(503, &[("retry-after", seconds)])
}

/// The whole seconds a held first open names in "retry in N s".
fn named_delay(error: &ovstorage_plugin::Error) -> u64 {
    let message = error.message();
    let tail = message
        .rsplit_once("retry in ")
        .unwrap_or_else(|| panic!("the message names no delay: {message}"))
        .1;
    tail.trim_end_matches(" s")
        .parse()
        .unwrap_or_else(|_| panic!("the delay is not whole seconds: {message}"))
}

// === The fixture ===

/// The helpers write the bytes the Hub was recorded sending, one chunk per
/// helper, behind the recorded response head.
#[tokio::test]
async fn the_fixture_writes_the_recorded_bytes() {
    within_budget(async {
        const KEY: &str = "6af70123000000bd000000";
        assert_eq!(
            ready_payload(KEY),
            "event: ready\ndata: {\"cursor\":\"6af70123000000bd000000\"}\n\n"
        );
        assert_eq!(ready_without_cursor_payload(), "event: ready\ndata: {}\n\n");
        assert_eq!(ping_payload(), ": ping\n\n");
        assert_eq!(
            reconnect_payload(KEY),
            "event: reconnect\ndata: {\"cursor\":\"6af70123000000bd000000\"}\n\n"
        );
        assert_eq!(
            reset_payload(),
            "event: reset\ndata: {\"reason\":\"cursor_too_old\"}\n\n"
        );
        // A replay and its `ready` in one chunk.
        let seed = add_entry(
            "probe-h3-gates/g11/seed.txt",
            9,
            "5823a70f3c477d069042ba02dd7b4f49e0b0d6bda27e4afb30e1843c54abc578",
            "2026-11-13T12:22:43.209Z",
            "2026-11-13T12:20:50.779Z",
        );
        assert_eq!(
            [
                changes_payload("6af7011300000171000000", std::slice::from_ref(&seed)),
                ready_payload("6af7011300000171000000"),
            ]
            .concat(),
            "event: changes\ndata: {\"cursor\":\"6af7011300000171000000\",\"changes\":[{\"path\":\
             \"probe-h3-gates/g11/seed.txt\",\"op\":\"add\",\"size\":9,\"xetHash\":\
             \"5823a70f3c477d069042ba02dd7b4f49e0b0d6bda27e4afb30e1843c54abc578\",\"uploadedAt\":\
             \"2026-11-13T12:22:43.209Z\",\"mtime\":\"2026-11-13T12:20:50.779Z\",\"mtimeNanos\":0}\
             ]}\n\nevent: ready\ndata: {\"cursor\":\"6af7011300000171000000\"}\n\n"
        );
        // One rename as one stream received it.
        assert_eq!(
            changes_payload(
                "6af70da6000013e5000000",
                &[
                    add_entry(
                        "probe-h3-gates/g3/c.txt",
                        10,
                        "21f71d44208f055cba3b9d07c48ea04ae447519461008d9692a18e2bb06f907e",
                        "2026-11-13T13:16:22.051Z",
                        "2026-11-13T13:16:21.977Z",
                    ),
                    delete("probe-h3-gates/g3/b.txt"),
                ]
            ),
            "event: changes\ndata: {\"cursor\":\"6af70da6000013e5000000\",\"changes\":[{\"path\":\
             \"probe-h3-gates/g3/c.txt\",\"op\":\"add\",\"size\":10,\"xetHash\":\
             \"21f71d44208f055cba3b9d07c48ea04ae447519461008d9692a18e2bb06f907e\",\"uploadedAt\":\
             \"2026-11-13T13:16:22.051Z\",\"mtime\":\"2026-11-13T13:16:21.977Z\",\"mtimeNanos\":0},\
             {\"path\":\"probe-h3-gates/g3/b.txt\",\"op\":\"delete\"}]}\n\n"
        );
        // The cleared mtime.
        assert_eq!(
            changes_payload(
                "6af70e1500000446000000",
                &[update_cleared_mtime_entry(
                    "probe-h3-gates/g13/m.txt",
                    "2026-11-13T13:18:13.812Z"
                )]
            ),
            "event: changes\ndata: {\"cursor\":\"6af70e1500000446000000\",\"changes\":[{\"path\":\
             \"probe-h3-gates/g13/m.txt\",\"op\":\"update\",\"uploadedAt\":\
             \"2026-11-13T13:18:13.812Z\",\"mtime\":null,\"mtimeNanos\":null}]}\n\n"
        );

        // On the wire: the recorded head, then each helper's payload as one
        // chunk, then the terminal chunk.
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let hub = EventsHub::start();
        let authority = hub.origin().trim_start_matches("http://").to_string();
        let mut client = tokio::net::TcpStream::connect(&authority).await.unwrap();
        client
            .write_all(
                format!("GET {EVENTS_PATH}?cursor=a%2Bb HTTP/1.1\r\nhost: {authority}\r\n\r\n")
                    .as_bytes(),
            )
            .await
            .unwrap();
        let conn = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(conn.query(), cursor("a+b"));
        assert_eq!(hub.open_streams(), 1);
        conn.ready(KEY).ping();
        conn.finish();
        let mut wire = Vec::new();
        client.read_to_end(&mut wire).await.unwrap();
        let wire = String::from_utf8(wire).unwrap();
        let (head, body) = wire.split_once("\r\n\r\n").expect("a head and a body");
        let mut head_lines: Vec<&str> = head.split("\r\n").collect();
        let date = head_lines.remove(3);
        assert_eq!(
            head_lines,
            vec![
                "HTTP/1.1 200 OK",
                "content-type: text/event-stream",
                "cache-control: no-cache",
                "transfer-encoding: chunked",
                "connection: keep-alive",
            ]
        );
        assert!(
            date.starts_with("date: Fri, 13 Nov 2026 "),
            "the head carries the fixture's own clock: {date}"
        );
        let ready = ready_payload(KEY);
        assert_eq!(
            body,
            format!(
                "{:x}\r\n{ready}\r\n{:x}\r\n: ping\n\n\r\n0\r\n\r\n",
                ready.len(),
                ": ping\n\n".len()
            )
        );
        assert_eq!(hub.open_streams(), 0, "a finished stream is not open");
        assert_eq!(hub.max_open_streams(), 1);
    })
    .await;
}

// === Mapping ===

/// The three operations of the feed are the three change kinds.
#[tokio::test]
async fn adds_updates_and_deletes_arrive_as_created_modified_and_deleted() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        conn.changes("c1", &[add("d/a.bin")]);
        conn.changes("c2", &[update("d/a.bin")]);
        conn.changes("c3", &[delete("d/a.bin")]);

        watch.object("d/a.bin", ChangeKind::Created).await;
        watch.object("d/a.bin", ChangeKind::Modified).await;
        watch.object("d/a.bin", ChangeKind::Deleted).await;
        sentinel(&conn, "c4", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery]);
    })
    .await;
}

/// Entries of one frame are delivered in the frame's order, a path that
/// appears three times included.
#[tokio::test]
async fn several_entries_of_one_path_in_one_frame_arrive_in_order() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        conn.changes(
            "c1",
            &[add("d/a.bin"), update("d/a.bin"), delete("d/a.bin")],
        );

        watch.object("d/a.bin", ChangeKind::Created).await;
        watch.object("d/a.bin", ChangeKind::Modified).await;
        watch.object("d/a.bin", ChangeKind::Deleted).await;
        sentinel(&conn, "c2", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A rename the Hub reports in two frames is a `Created` at the destination
/// and then a `Deleted` at the source; no rename event is made of them.
#[tokio::test]
async fn a_rename_in_two_frames_arrives_as_created_then_deleted() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "g3/", recursive()).await;

        conn.changes("6af70da60000077c000000", &[add("g3/c.txt")]);
        conn.changes("6af70da6000013e5000000", &[delete("g3/b.txt")]);

        watch.created("g3/c.txt").await;
        watch.object("g3/b.txt", ChangeKind::Deleted).await;
        sentinel(&conn, "c9", "g3/~end", vec![&mut watch]).await;
    })
    .await;
}

/// The same rename in one frame arrives the same way.
#[tokio::test]
async fn a_rename_in_one_frame_arrives_as_created_then_deleted() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "g3/", recursive()).await;

        conn.changes(
            "6af70da6000013e5000000",
            &[add("g3/c.txt"), delete("g3/b.txt")],
        );

        watch.created("g3/c.txt").await;
        watch.object("g3/b.txt", ChangeKind::Deleted).await;
        sentinel(&conn, "c9", "g3/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A batch the Hub applies over several seconds arrives as several frames;
/// every entry is delivered once, in order.
#[tokio::test]
async fn a_batch_spread_over_six_frames_arrives_in_order_and_once() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "batch/", recursive()).await;

        let keys: Vec<String> = (0..50)
            .map(|index| format!("batch/{index:02}.bin"))
            .collect();
        for (frame, entries) in keys.chunks(9).enumerate() {
            let entries: Vec<String> = entries.iter().map(|key| add(key)).collect();
            conn.changes(&format!("c{}", frame + 1), &entries);
        }
        assert_eq!(keys.chunks(9).count(), 6);

        for key in &keys {
            watch.created(key).await;
        }
        sentinel(&conn, "c7", "batch/~end", vec![&mut watch]).await;
        assert_eq!(hub.hits(EVENTS_PATH), 1);
    })
    .await;
}

/// A copy onto a key that exists is an `update` on the feed and so a
/// `Modified` event carrying the new content's hash.
#[tokio::test]
async fn a_copy_onto_an_existing_key_arrives_as_modified() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        const COPIED_HASH: &str =
            "21f71d44208f055cba3b9d07c48ea04ae447519461008d9692a18e2bb06f907e";
        conn.changes(
            "c1",
            &[update_entry(
                "d/dst.bin",
                10,
                COPIED_HASH,
                "2026-11-13T13:16:22.051Z",
            )],
        );

        let event = watch.object("d/dst.bin", ChangeKind::Modified).await;
        let (etag, size, _, _) = fields(&event);
        assert_eq!(etag.as_deref(), Some(COPIED_HASH));
        assert_eq!(size, Some(10));
        sentinel(&conn, "c2", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A `Created` event states what a listing of the same key states: the Xet
/// hash as the etag, the size, and the object's own mtime.
#[tokio::test]
async fn a_created_event_carries_the_etag_size_and_mtime_a_listing_reports() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.list_entries(&json!([{
            "type": "file",
            "path": "d/a.bin",
            "size": ENTRY_SIZE,
            "xetHash": ENTRY_XET_HASH,
            "mtime": ENTRY_MTIME,
            "mtimeNanos": 0,
            "uploadedAt": ENTRY_UPLOADED_AT,
            "contentType": "application/octet-stream",
        }]));
        let listed = list(&layer, "d/", ListOptions::default()).await;
        assert_eq!(listed.len(), 1, "{listed:?}");

        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;
        conn.changes("c1", &[add("d/a.bin")]);
        let event = watch.created("d/a.bin").await;

        let (etag, size, mtime, at) = fields(&event);
        assert_eq!(etag.as_deref(), Some(ENTRY_XET_HASH));
        assert_eq!(etag, listed[0].etag);
        assert_eq!(size, Some(ENTRY_SIZE));
        assert_eq!(size, listed[0].size);
        assert_eq!(mtime, Some(timestamp(ENTRY_MTIME)));
        assert_eq!(mtime, listed[0].mtime);
        assert_eq!(at, timestamp(ENTRY_UPLOADED_AT), "the Hub's own stamp");
    })
    .await;
}

/// An `update` names only what changed. What it does not name stays absent
/// on the event: an mtime filled from the upload time would disagree with a
/// stat of an object whose mtime the writer set.
#[tokio::test]
async fn a_modified_event_carries_only_what_the_hub_named() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        // An identical overwrite: the upload time alone.
        conn.changes(
            "c1",
            &[
                r#"{"path":"d/same.bin","op":"update","uploadedAt":"2026-11-13T13:18:13.812Z"}"#
                    .to_string(),
            ],
        );
        // Other bytes of the same size: the hash, and no size.
        conn.changes(
            "c2",
            &[format!(
                "{{\"path\":\"d/other.bin\",\"op\":\"update\",\"xetHash\":\"{ENTRY_XET_HASH}\",\
                 \"uploadedAt\":\"2026-11-13T13:18:14.000Z\"}}"
            )],
        );

        let same = watch.object("d/same.bin", ChangeKind::Modified).await;
        assert_eq!(
            fields(&same),
            (None, None, None, timestamp("2026-11-13T13:18:13.812Z"))
        );
        let other = watch.object("d/other.bin", ChangeKind::Modified).await;
        assert_eq!(
            fields(&other),
            (
                Some(ENTRY_XET_HASH.to_string()),
                None,
                None,
                timestamp("2026-11-13T13:18:14.000Z")
            )
        );
    })
    .await;
}

/// An explicit `"mtime": null` says the mtime was cleared, and the object
/// then lists with its upload time; the event reports that time.
#[tokio::test]
async fn a_modified_event_whose_mtime_was_cleared_carries_the_upload_time() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "g13/", recursive()).await;

        conn.changes(
            "6af70e1500000446000000",
            &[update_cleared_mtime_entry(
                "g13/m.txt",
                "2026-11-13T13:18:13.812Z",
            )],
        );

        let event = watch.object("g13/m.txt", ChangeKind::Modified).await;
        let uploaded = timestamp("2026-11-13T13:18:13.812Z");
        assert_eq!(fields(&event), (None, None, Some(uploaded), uploaded));
    })
    .await;
}

/// A `Deleted` event carries no fact about the object, and its time is the
/// time the frame was received.
#[tokio::test]
async fn a_deleted_event_carries_no_object_facts() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        let before = SystemTime::now();
        conn.changes("c1", &[delete("d/gone.bin")]);
        let event = watch.object("d/gone.bin", ChangeKind::Deleted).await;
        let after = SystemTime::now();

        let (etag, size, mtime, at) = fields(&event);
        assert_eq!((etag, size, mtime), (None, None, None));
        assert!(
            before <= at && at <= after,
            "received between {before:?} and {after:?}, stamped {at:?}"
        );
    })
    .await;
}

/// The event's path is the raw key, and its address is spelled the way a
/// listing spells the same key.
#[tokio::test]
async fn an_event_address_equals_the_listed_address_of_its_key() {
    within_budget(async {
        const RAW_KEY: &str = "sp ace/ü+100%.txt";
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.list_entries(&json!([{
            "type": "file",
            "path": RAW_KEY,
            "size": ENTRY_SIZE,
            "xetHash": ENTRY_XET_HASH,
            "mtime": ENTRY_MTIME,
            "mtimeNanos": 0,
            "uploadedAt": ENTRY_UPLOADED_AT,
        }]));
        let listed = list(
            &layer,
            "",
            ListOptions {
                recursive: true,
                ..ListOptions::default()
            },
        )
        .await;
        let listed: Vec<ObjectInfo> = listed
            .into_iter()
            .filter(|item| item.kind == ObjectKind::File)
            .collect();
        assert_eq!(listed.len(), 1, "{listed:?}");

        let (mut watch, conn) = open(&hub, &layer, "", recursive()).await;
        conn.changes("c1", &[add(RAW_KEY)]);
        let ChangeEvent::Object { address, kind, .. } = watch.event().await else {
            panic!("an object event");
        };

        assert_eq!(kind, ChangeKind::Created);
        assert_eq!(address, listed[0].address);
        assert!(
            address
                .as_str()
                .ends_with("/acme/demo/sp%20ace/%C3%BC+100%25.txt"),
            "{address}"
        );
    })
    .await;
}

// === Prefix and depth ===

/// A non-recursive watch sees the direct children of its prefix. A change
/// deeper down is not reported, and no event is invented for the directory
/// it sits in.
#[tokio::test]
async fn a_non_recursive_watch_sees_direct_children_only_and_no_directory_event() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", one_level()).await;

        conn.changes(
            "c1",
            &[
                add("d/sub/deep.bin"),
                add("other/x.bin"),
                add("d/child.bin"),
                add("d/sub/deeper/y.bin"),
            ],
        );

        watch.created("d/child.bin").await;
        sentinel(&conn, "c2", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A recursive watch sees every depth under its prefix and nothing beside
/// it.
#[tokio::test]
async fn a_recursive_watch_sees_every_depth() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        conn.changes(
            "c1",
            &[
                add("d/sub/deep.bin"),
                add("other/x.bin"),
                add("d/child.bin"),
                add("dx/sibling.bin"),
                add("d/sub/deeper/y.bin"),
            ],
        );

        watch.created("d/sub/deep.bin").await;
        watch.created("d/child.bin").await;
        watch.created("d/sub/deeper/y.bin").await;
        sentinel(&conn, "c2", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A change to the key that names the watched directory itself is not a
/// change under it, at either depth.
#[tokio::test]
async fn a_change_to_the_watched_key_itself_is_not_reported() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut deep, conn) = open(&hub, &layer, "d/", recursive()).await;
        let mut shallow = join(&layer, "d/", one_level()).await;

        conn.changes("c1", &[add("d"), update("d"), delete("d")]);

        sentinel(&conn, "c2", "d/~end", vec![&mut deep, &mut shallow]).await;
    })
    .await;
}

/// A prefix given without its trailing slash is watched as the directory of
/// that name: keys under `d/` are reported, a key that merely starts with
/// `d` is not.
#[tokio::test]
async fn a_slashless_prefix_is_watched_as_its_directory() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d", recursive()).await;

        conn.changes("c1", &[add("dx/sibling.bin"), add("d/child.bin")]);

        watch.created("d/child.bin").await;
        sentinel(&conn, "c2", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A bucket is flat, so a prefix is watchable before its first object: the
/// call asks nothing about the prefix and answers no `NotFound`.
#[tokio::test]
async fn a_prefix_with_no_object_under_it_is_watched_and_reports_its_first_object() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "not/yet/here/", recursive()).await;
        assert_eq!(
            hub.wire(),
            vec![format!("GET {WHOAMI_PATH}"), format!("GET {EVENTS_PATH}"),],
            "the open sends the events request and nothing else"
        );

        conn.changes("c1", &[add("not/yet/here/first.bin")]);

        watch.created("not/yet/here/first.bin").await;
    })
    .await;
}

/// A bucket address carries no modifier; one is refused before any request.
#[tokio::test]
async fn a_prefix_with_a_query_is_refused_before_any_request() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;

        let error = watch_call(
            &layer,
            address::parse("hf://buckets/acme/demo/d/?revision=main").unwrap(),
            recursive(),
            None,
        )
        .await
        .expect_err("a bucket address with a query is refused");

        assert_eq!(error.code(), ErrorCode::InvalidArgument, "{error}");
        assert_eq!(hub.hits(EVENTS_PATH), 0);
        assert_eq!(hub.wire(), vec![format!("GET {WHOAMI_PATH}")]);
    })
    .await;
}

/// The feed reports no metadata-only change and is pushed, so the two
/// options that concern those change neither the events nor the requests.
#[tokio::test]
async fn include_metadata_changes_and_poll_interval_change_nothing() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut plain, conn) = open(&hub, &layer, "d/", recursive()).await;
        let mut tuned = join(
            &layer,
            "d/",
            WatchDirectoryOptions {
                recursive: true,
                include_metadata_changes: false,
                poll_interval: Duration::from_secs(3600),
            },
        )
        .await;

        conn.changes(
            "c1",
            &[add("d/a.bin"), update("d/a.bin"), delete("d/a.bin")],
        );

        for watch in [&mut plain, &mut tuned] {
            watch.object("d/a.bin", ChangeKind::Created).await;
            watch.object("d/a.bin", ChangeKind::Modified).await;
            watch.object("d/a.bin", ChangeKind::Deleted).await;
        }
        sentinel(&conn, "c2", "d/~end", vec![&mut plain, &mut tuned]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery]);
    })
    .await;
}

// === Opening ===

/// The first watch sends one events request: no query, the bearer, an
/// event-stream `Accept`, and no bucket lookup.
#[tokio::test]
async fn the_first_open_is_one_parameterless_request() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (_watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        assert_eq!(
            hub.wire(),
            vec![format!("GET {WHOAMI_PATH}"), format!("GET {EVENTS_PATH}"),]
        );
        assert_eq!(conn.request.target, EVENTS_PATH, "no query, no `?`");
        assert_eq!(conn.request.header("authorization"), Some(BEARER));
        assert_eq!(conn.request.header("accept"), Some("text/event-stream"));
        assert_eq!(hub.hits(INFO_PATH), 0);
        assert_eq!(hub.open_streams(), 1);
    })
    .await;
}

/// The call returns once the Hub has sent `ready` and not before: a head,
/// a frame and a ping do not establish the watch.
#[tokio::test]
async fn a_watch_returns_only_after_ready() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let cancel = CancellationToken::new();
        let call = watch_call(&layer, bucket_address("d/"), recursive(), Some(cancel.clone()));
        tokio::pin!(call);

        let conn = tokio::select! {
            conn = hub.next_stream(EVENT_WAIT) => conn,
            early = &mut call => panic!("the call returned at the response head: {:?}", early.is_ok()),
        };
        conn.changes("c-early", &[add("d/early.bin")]);
        conn.ping();
        assert!(
            tokio::time::timeout(Duration::from_millis(500), &mut call)
                .await
                .is_err(),
            "the call is still pending before `ready`"
        );

        conn.ready("c0");
        let mut watch = Watch::new(call.await.expect("the watch opens at `ready`"), cancel);

        // The frame that preceded `ready` predates the watch.
        sentinel(&conn, "c1", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A `changes` frame that precedes `ready` on a first open reports changes
/// made before the watch began, and is not delivered, also when it shares a
/// chunk with `ready`.
#[tokio::test]
async fn a_frame_before_ready_on_the_first_open_is_not_delivered() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            conn.chunk(&[
                changes_payload("c-early", &[add("d/early.bin")]),
                ready_payload("c0"),
            ]);
        })
        .await;

        sentinel(&conn, "c1", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A frame that follows `ready` in the same chunk is live and is delivered.
#[tokio::test]
async fn a_live_frame_in_the_chunk_that_carries_ready_is_delivered() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            conn.chunk(&[
                ready_payload("c0"),
                changes_payload("c1", &[add("d/live.bin")]),
            ]);
        })
        .await;

        watch.created("d/live.bin").await;
        sentinel(&conn, "c2", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A change the Hub sends right behind `ready`, before the caller has its
/// stream, is delivered: the watch is live from `ready`.
#[tokio::test]
async fn a_change_right_after_the_watch_returns_is_delivered() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            conn.ready("c0");
            conn.changes("c1", &[add("d/first.bin")]);
            conn.changes("c2", &[add("d/second.bin")]);
        })
        .await;

        watch.created("d/first.bin").await;
        watch.created("d/second.bin").await;
        sentinel(&conn, "c3", "d/~end", vec![&mut watch]).await;
    })
    .await;
}

/// A connection configured `read_only` watches: watching is a read.
#[tokio::test]
async fn a_tokened_read_only_bucket_watches() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = connect(
            &hub,
            Some(TOKEN),
            vec![("read_only", ConfigValue::Bool(true))],
        )
        .await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        conn.changes("c1", &[add("d/a.bin")]);

        watch.created("d/a.bin").await;
        assert_eq!(conn.request.header("authorization"), Some(BEARER));
    })
    .await;
}

/// A bucket connection added without a token does not advertise the watch
/// and refuses it before any request, naming the remedy.
#[tokio::test]
async fn an_anonymous_bucket_root_refuses_a_watch_before_any_request() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, connection) = connect(&hub, None, Vec::new()).await;
        assert!(matches!(
            connection.auth_state,
            ConnectionAuthState::Anonymous
        ));

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
        assert!(
            error
                .message()
                .contains("remove it and re-add it with a token to watch the bucket"),
            "{error}"
        );
        assert_eq!(hub.captures().len(), 0, "{:?}", hub.wire());
    })
    .await;
}

/// The Hub publishes no change feed for a repository, so a repository root
/// refuses a watch before any request, with a token and without one.
#[tokio::test]
async fn a_repository_root_refuses_a_watch_before_any_request() {
    within_budget(async {
        for token in [Some(TOKEN), None] {
            let hub = MockHub::start();
            let layer = repo_layer(&hub, token).await;
            // Scripting clears the captures of the add-time verify.
            hub.script_hub(Vec::new());

            for prefix in [repo_address(""), repo_address("docs/")] {
                let error = watch_call(&layer, prefix, recursive(), None)
                    .await
                    .expect_err("a repository does not watch");
                assert_eq!(error.code(), ErrorCode::Unsupported, "{token:?}: {error}");
                assert!(
                    error.message().contains(
                        "huggingface repository connections do not support watch_directory"
                    ),
                    "{error}"
                );
            }
            assert_eq!(hub.hub_hits(), 0, "{token:?}: {:?}", hub.hub_captures());
            assert_eq!(hub.store_hits(), 0);
        }
    })
    .await;
}

/// A `ready` that carries no cursor establishes the watch. With no cursor
/// to resume from, the next stream is opened without one and reports
/// `Lapsed`.
#[tokio::test]
async fn a_ready_without_a_cursor_establishes_the_watch() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            conn.ready_without_cursor();
        })
        .await;

        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.ready("c1");

        watch.lapsed().await;
        sentinel(&second, "c2", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, EventQuery::NoQuery]);
        assert_eq!(lapse_reasons(&logs), vec!["no_cursor"]);
    })
    .await;
}

// === Resume ===

/// A stream cut in the middle of its body is reopened from the cursor of
/// the last frame received; the Hub replays what was missed, the replay is
/// delivered once, and nothing is reported as lost.
#[tokio::test]
async fn a_dropped_stream_resumes_from_its_last_cursor_and_replays_once() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/seen.bin")]);
        watch.created("d/seen.bin").await;

        first.abort();
        let second = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(second.query(), cursor("c1"));
        assert_eq!(second.request.header("authorization"), Some(BEARER));
        second.replay_then_ready("c2", &[add("d/missed.bin")]);

        watch.created("d/missed.bin").await;
        sentinel(&second, "c3", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1")]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
        assert_eq!(resumed_replays(&logs), vec!["1"]);
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// The Hub ends a session it announces with `reconnect`. After a change
/// the cursor is fresh, the resume is confirmed by a `ready` naming it, and
/// no `Lapsed` is reported.
#[tokio::test]
async fn a_session_recycled_after_a_change_resumes_without_a_lapse() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/live.bin")]);
        watch.created("d/live.bin").await;

        first.reconnect("c1");
        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.ready("c1");

        sentinel(&second, "c2", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1")]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
    })
    .await;
}

/// The cursor a `reconnect` frame carries is not adopted: the resume point
/// is the cursor of the last `ready` or `changes` frame.
#[tokio::test]
async fn an_unseen_reconnect_cursor_is_not_used() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        first.reconnect("c9");
        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.ready("c0");

        sentinel(&second, "c1", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c0")]);
    })
    .await;
}

/// The cursor is an opaque string: it goes back exactly as it came,
/// whatever characters it holds.
#[tokio::test]
async fn a_cursor_is_sent_back_byte_for_byte() {
    within_budget(async {
        const ODD: &str = "6af7+01/23=00 00&bd?00#é%41\"\\";
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            conn.ready(ODD);
        })
        .await;

        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(second.query(), cursor(ODD), "{}", second.request.target);
        second.ready(ODD);

        sentinel(&second, "c1", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor(ODD)]);
    })
    .await;
}

/// A resume whose chunk holds the replay, the `ready` and a frame that is
/// already live delivers both frames once, in order.
#[tokio::test]
async fn a_resume_chunk_holding_replay_ready_and_a_live_frame_delivers_both_once_in_order() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/seen.bin")]);
        watch.created("d/seen.bin").await;

        first.abort();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.chunk(&[
            changes_payload("c2", &[add("d/missed.bin")]),
            ready_payload("c2"),
            changes_payload("c3", &[add("d/live.bin")]),
        ]);

        watch.created("d/missed.bin").await;
        watch.created("d/live.bin").await;
        sentinel(&second, "c4", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1")]);
    })
    .await;
}

/// A connection the peer cuts without a `reconnect` frame is reopened and
/// resumed like any other; the watch sees no error.
#[tokio::test]
async fn a_connection_reset_without_a_reconnect_frame_is_resumed_and_reports_no_error() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        first.ping();
        first.abort();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.ready("c0");

        sentinel(&second, "c1", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c0")]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
    })
    .await;
}

// === Lapsed ===

/// A cursor the Hub answers with `reset` cannot show what was missed: the
/// next stream is opened without a resume point and one `Lapsed` follows
/// its `ready`, so a consumer that relists is already covered.
#[tokio::test]
async fn a_refused_cursor_is_reported_as_lapsed_on_a_new_stream() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/live.bin")]);
        watch.created("d/live.bin").await;

        first.reconnect("c1");
        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(second.query(), cursor("c1"));
        second.reset();
        second.finish();
        let third = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(third.query(), EventQuery::NoQuery);
        // Nothing is reported while the new stream is not live.
        third.ready("c2");

        watch.lapsed().await;
        sentinel(&third, "c3", "d/~end", vec![&mut watch]).await;
        assert_event_queries(
            &hub,
            &[EventQuery::NoQuery, cursor("c1"), EventQuery::NoQuery],
        );
        assert_eq!(lapse_reasons(&logs), vec!["cursor_refused"]);
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// The Hub's recycle of a session on which nothing changed: the cursor the
/// session began with is sent back, the Hub refuses it, and the watch
/// reports `Lapsed` on a new stream.
#[tokio::test]
async fn a_quiet_session_recycled_by_the_hub_reports_lapsed_on_a_new_stream() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        first.reconnect("c0");
        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.reset();
        second.finish();
        let third = hub.next_stream(EVENT_WAIT).await;
        third.ready("c1");

        watch.lapsed().await;
        sentinel(&third, "c2", "d/~end", vec![&mut watch]).await;
        assert_event_queries(
            &hub,
            &[EventQuery::NoQuery, cursor("c0"), EventQuery::NoQuery],
        );
        assert_eq!(lapse_reasons(&logs), vec!["cursor_refused"]);
    })
    .await;
}

/// A resume is exact only when the Hub's `ready` names the cursor that was
/// sent or the change it replayed. Any other `ready` is not trusted: that
/// stream is dropped and the next is opened without a resume point.
#[tokio::test]
async fn a_cursor_resume_answered_by_an_unrelated_ready_is_not_trusted() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/live.bin")]);
        watch.created("d/live.bin").await;

        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(second.query(), cursor("c1"));
        second.ready("c9");
        // A frame on the stream that was not trusted is never delivered.
        second.changes("c10", &[add("d/untrusted.bin")]);
        assert!(
            second.wait_peer_closed(CLOSE_WAIT).await,
            "the unconfirmed stream is dropped"
        );
        let third = hub.next_stream(EVENT_WAIT).await;
        third.ready("c2");

        watch.lapsed().await;
        sentinel(&third, "c3", "d/~end", vec![&mut watch]).await;
        assert_event_queries(
            &hub,
            &[EventQuery::NoQuery, cursor("c1"), EventQuery::NoQuery],
        );
        assert_eq!(lapse_reasons(&logs), vec!["cursor_unconfirmed"]);
    })
    .await;
}

/// After a `Lapsed` the stream stays open: a later change is delivered, and
/// the new stream's cursor is the resume point from then on.
#[tokio::test]
async fn a_change_after_a_lapsed_reopen_is_delivered() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.reset();
        second.finish();
        let third = hub.next_stream(EVENT_WAIT).await;
        third.ready("c1");
        watch.lapsed().await;

        third.changes("c2", &[add("d/after.bin")]);
        watch.created("d/after.bin").await;

        third.finish();
        let fourth = hub.next_stream(EVENT_WAIT).await;
        fourth.ready("c2");
        sentinel(&fourth, "c3", "d/~end", vec![&mut watch]).await;
        assert_event_queries(
            &hub,
            &[
                EventQuery::NoQuery,
                cursor("c0"),
                EventQuery::NoQuery,
                cursor("c2"),
            ],
        );
    })
    .await;
}

/// `Lapsed` is a gap for every watch on the connection, whatever its
/// prefix.
#[tokio::test]
async fn a_lapse_reaches_two_watches_on_disjoint_prefixes() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut left, first) = open(&hub, &layer, "left/", recursive()).await;
        let mut right = join(&layer, "right/", one_level()).await;

        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        second.reset();
        second.finish();
        let third = hub.next_stream(EVENT_WAIT).await;
        third.ready("c1");

        left.lapsed().await;
        right.lapsed().await;
        third.changes("c2", &[add("left/~end"), add("right/~end")]);
        left.created("left/~end").await;
        right.created("right/~end").await;
        assert_event_queries(
            &hub,
            &[EventQuery::NoQuery, cursor("c0"), EventQuery::NoQuery],
        );
    })
    .await;
}

/// A frame holding a change of a kind the plugin does not know: the entries
/// it can read are delivered, one `Lapsed` covers the one it cannot, and
/// the frame's cursor is still the resume point.
#[tokio::test]
async fn a_change_of_an_unknown_kind_is_lapsed_beside_its_readable_entries() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        first.changes(
            "c1",
            &[
                add("d/x.bin"),
                r#"{"path":"d/y.bin","op":"rename","to":"d/z.bin"}"#.to_string(),
            ],
        );
        watch.created("d/x.bin").await;
        watch.lapsed().await;

        first.finish();
        let second = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(second.query(), cursor("c1"));
        second.ready("c1");

        // The resume was exact, so it reports nothing more.
        sentinel(&second, "c2", "d/~end", vec![&mut watch]).await;
        assert_eq!(lapse_reasons(&logs), vec!["unknown_change"]);
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1")]);
    })
    .await;
}

// === Tolerance ===

/// An event name the plugin does not know is skipped and the stream stays
/// open.
#[tokio::test]
async fn an_unknown_event_is_ignored() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;

        conn.raw(b"event: heartbeat\ndata: {\"beat\":1}\n\n");
        conn.raw(b"event: notice\nid: 7\nretry: 5000\ndata: not json at all\n\n");

        sentinel(&conn, "c1", "d/~end", vec![&mut watch]).await;
        assert_eq!(hub.hits(EVENTS_PATH), 1, "the stream was not reopened");
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
    })
    .await;
}

/// A `changes` frame that cannot be read ends its session: what it held is
/// unknown, so the next stream is opened without a resume point and one
/// `Lapsed` follows its `ready`.
#[tokio::test]
async fn a_frame_that_does_not_parse_is_reported_as_lapsed_after_reconnecting() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        first.raw(b"event: changes\ndata: {\"cursor\":\"c1\",\"changes\":[{\"path\"\n\n");
        assert!(
            first.wait_peer_closed(CLOSE_WAIT).await,
            "a session that sent an unreadable frame is dropped"
        );
        let second = hub.next_stream(EVENT_WAIT).await;
        second.ready("c2");

        watch.lapsed().await;
        sentinel(&second, "c3", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, EventQuery::NoQuery]);
        assert_eq!(lapse_reasons(&logs), vec!["unreadable_frame"]);
    })
    .await;
}

/// Frames are read whatever their line ending and wherever a chunk splits
/// them.
#[tokio::test]
async fn crlf_and_cr_frames_and_split_chunks_are_read() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            // `ready` with CRLF line endings, split inside a field name and
            // between the CR and the LF of a line ending.
            conn.raw(b"event: ready\r\nda");
            conn.raw(b"ta: {\"cursor\":\"c0\"}\r");
            conn.raw(b"\n\r\n");
        })
        .await;

        let crlf = changes_payload("c1", &[add("d/crlf.bin")]).replace('\n', "\r\n");
        conn.raw(crlf.as_bytes());
        let cr = changes_payload("c2", &[add("d/cr.bin")]).replace('\n', "\r");
        conn.raw(cr.as_bytes());
        // One frame over three chunks, and two frames in one chunk.
        let split = changes_payload("c3", &[add("d/split.bin")]);
        let (head, tail) = split.split_at(split.len() / 2);
        let (middle, end) = tail.split_at(tail.len() - 1);
        conn.raw(head.as_bytes());
        conn.raw(middle.as_bytes());
        conn.chunk(&[
            end.to_string(),
            changes_payload("c4", &[add("d/joined-a.bin")]),
            changes_payload("c5", &[add("d/joined-b.bin")]),
        ]);

        for key in [
            "d/crlf.bin",
            "d/cr.bin",
            "d/split.bin",
            "d/joined-a.bin",
            "d/joined-b.bin",
        ] {
            watch.created(key).await;
        }
        sentinel(&conn, "c6", "d/~end", vec![&mut watch]).await;
        assert_eq!(hub.hits(EVENTS_PATH), 1);
    })
    .await;
}

/// The events response stays open past the deadline every other Hub API
/// request carries.
#[tokio::test]
async fn a_stream_outlives_the_api_request_deadline() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;
        let opened = std::time::Instant::now();

        for _ in 0..3 {
            conn.after(Duration::from_secs(10)).ping();
        }
        conn.after(Duration::from_secs(2));
        conn.changes("c1", &[add("d/~end")]);

        match watch.pull(Duration::from_secs(60)).await {
            Pulled::Item(Ok(ChangeEvent::Object { address, .. }))
                if address.as_str() == "hf://buckets/acme/demo/d/~end" => {}
            other => panic!("expected the sentinel, got {other:?}"),
        }
        assert!(
            opened.elapsed() >= Duration::from_secs(32),
            "the sentinel was written 32 s into the stream: {:?}",
            opened.elapsed()
        );
        assert_eq!(hub.hits(EVENTS_PATH), 1, "the one stream carried it");
        assert_eq!(hub.open_streams(), 1);
    })
    .await;
}

// === One stream per connection ===

/// Every watch on a connection is served by one events stream, each
/// filtered to its own prefix.
#[tokio::test]
async fn two_watches_on_one_connection_share_one_stream() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut left, conn) = open(&hub, &layer, "left/", recursive()).await;
        let mut right = join(&layer, "right/", recursive()).await;

        conn.changes("c1", &[add("left/a.bin"), add("right/b.bin")]);

        left.created("left/a.bin").await;
        right.created("right/b.bin").await;
        conn.changes("c2", &[add("left/~end"), add("right/~end")]);
        left.created("left/~end").await;
        right.created("right/~end").await;
        assert_eq!(hub.hits(EVENTS_PATH), 1);
        assert_eq!(hub.max_open_streams(), 1);
        assert_event_queries(&hub, &[EventQuery::NoQuery]);
    })
    .await;
}

/// A further watch attaches to the stream that is open and sends nothing.
#[tokio::test]
async fn a_second_watch_sends_no_request() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut first, conn) = open(&hub, &layer, "d/", recursive()).await;
        let before = hub.wire();

        // The fixture writes nothing for this call: it returns without a
        // `ready` of its own.
        let mut second = join(&layer, "d/", one_level()).await;

        assert_eq!(hub.wire(), before, "the second watch sent a request");
        sentinel(&conn, "c1", "d/~end", vec![&mut first, &mut second]).await;
        assert_eq!(hub.wire(), before);
        assert_eq!(hub.max_open_streams(), 1);
    })
    .await;
}

/// A watch that reads nothing overflows its own queue and is told `Lapsed`;
/// a watch beside it on the same stream is not.
#[tokio::test]
async fn a_slow_watch_is_lapsed_alone() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut slow, conn) = open(&hub, &layer, "slow/", recursive()).await;
        let mut fast = join(&layer, "fast/", recursive()).await;

        // More than one watch's queue holds, all for the watch that is not
        // being read.
        let flood: Vec<String> = (0..300)
            .map(|index| add(&format!("slow/{index:03}")))
            .collect();
        conn.changes("c1", &flood);
        conn.changes("c2", &[add("fast/~end")]);

        // The fast watch's first item is its sentinel: no `Lapsed` for it.
        // It also shows the whole flood has been fanned out.
        fast.created("fast/~end").await;
        slow.lapsed().await;
        // The slow watch stays open and delivers what its queue held.
        slow.created("slow/000").await;
        slow.created("slow/001").await;
    })
    .await;
}

// === Cancellation and lifecycle ===

/// Adding a connection opens no stream: the first watch does.
#[tokio::test]
async fn adding_a_bucket_connection_opens_no_stream() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;

        // A round trip through the connection gives anything the add had
        // started the chance to run.
        let listed = list(&layer, "", ListOptions::default()).await;

        assert!(listed.is_empty());
        assert_eq!(
            hub.wire(),
            vec![format!("GET {WHOAMI_PATH}"), format!("GET {TREE_PATH}")]
        );
        assert_eq!(hub.hits(EVENTS_PATH), 0);
        assert_eq!(hub.max_open_streams(), 0);
    })
    .await;
}

/// Cancelling the token ends the watch; dropping the last stream closes the
/// connection to the Hub.
#[tokio::test]
async fn cancelling_the_last_watch_ends_it_and_dropping_it_closes_the_stream() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;
        conn.changes("c1", &[add("d/a.bin")]);
        watch.created("d/a.bin").await;

        watch.cancel.cancel();
        watch.ended(Duration::from_secs(2)).await;

        drop(watch);
        assert!(
            conn.wait_peer_closed(CLOSE_WAIT).await,
            "dropping the last watch closes the events stream"
        );
        assert_eq!(hub.open_streams(), 0);
        assert_eq!(hub.hits(EVENTS_PATH), 1, "nothing was reopened");
    })
    .await;
}

/// A watch cancelled while another remains ends alone: the stream stays
/// open and keeps serving the other.
#[tokio::test]
async fn cancelling_one_of_two_watches_leaves_the_stream_open() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut leaving, conn) = open(&hub, &layer, "d/", recursive()).await;
        let mut staying = join(&layer, "d/", recursive()).await;

        leaving.cancel.cancel();
        leaving.ended(Duration::from_secs(2)).await;
        drop(leaving);

        conn.changes("c1", &[add("d/a.bin")]);
        staying.created("d/a.bin").await;
        sentinel(&conn, "c2", "d/~end", vec![&mut staying]).await;
        assert_eq!(hub.open_streams(), 1);
        assert_event_queries(&hub, &[EventQuery::NoQuery]);
    })
    .await;
}

/// A watch cancelled before the Hub has sent `ready` answers `Cancelled`,
/// and the request it had in flight is dropped with its connection.
#[tokio::test]
async fn a_watch_cancelled_before_ready_answers_cancelled_and_closes_the_connection() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let cancel = CancellationToken::new();
        let call = watch_call(&layer, bucket_address("d/"), recursive(), Some(cancel.clone()));
        tokio::pin!(call);
        let conn = tokio::select! {
            conn = hub.next_stream(EVENT_WAIT) => conn,
            early = &mut call => panic!("the call returned at the response head: {:?}", early.is_ok()),
        };

        cancel.cancel();
        let error = tokio::time::timeout(EVENT_WAIT, &mut call)
            .await
            .expect("a cancelled open returns")
            .expect_err("a cancelled open does not return a stream");

        assert_eq!(error.code(), ErrorCode::Cancelled, "{error}");
        assert!(
            conn.wait_peer_closed(CLOSE_WAIT).await,
            "the open's connection is closed"
        );
        assert_eq!(hub.hits(EVENTS_PATH), 1);
    })
    .await;
}

/// When the last watch has closed, the next one opens a new stream that
/// starts from now: no cursor is carried over and nothing is reported as
/// lost.
#[tokio::test]
async fn a_watch_after_the_last_one_closed_opens_a_new_stream_from_now() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut earlier, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/a.bin")]);
        earlier.created("d/a.bin").await;
        drop(earlier);
        assert!(first.wait_peer_closed(CLOSE_WAIT).await);

        let (mut later, second) = open_with(&hub, &layer, "d/", recursive(), |conn| {
            conn.ready("c5");
        })
        .await;

        sentinel(&second, "c6", "d/~end", vec![&mut later]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, EventQuery::NoQuery]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
        assert_eq!(hub.max_open_streams(), 1);
    })
    .await;
}

/// Removing the connection ends its watches and closes its stream, also
/// while something else still holds the connection's backend: here a
/// listing that was opened and not drained.
#[tokio::test]
async fn removing_the_connection_ends_its_watches_and_closes_the_stream() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, connection) = tokened(&hub).await;
        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;
        let mut other = join(&layer, "e/", one_level()).await;
        let pinned = layer
            .list_stream(
                Request::new(ListRequest {
                    prefix: bucket_address(""),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .expect("the listing opens");

        layer
            .remove_connection(Request::new(key_of(&connection)), None)
            .await
            .expect("the connection is removed");

        watch.ended(EVENT_WAIT).await;
        other.ended(EVENT_WAIT).await;
        assert!(
            conn.wait_peer_closed(CLOSE_WAIT).await,
            "the removed connection's stream is closed while the listing is still held"
        );
        assert_eq!(hub.hits(EVENTS_PATH), 1, "nothing was reopened");
        drop(pinned);
    })
    .await;
}

// === Credential rotation ===

/// A new token closes the stream opened under the old one and reopens it
/// under the new one, from the same cursor. The watch that was open stays
/// open and receives what the reopen replays.
#[tokio::test]
async fn a_credential_update_reopens_the_stream_under_the_new_token_and_keeps_the_watch() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, connection) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        assert_eq!(first.request.header("authorization"), Some(BEARER));
        first.changes("c1", &[add("d/before.bin")]);
        watch.created("d/before.bin").await;

        layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: key_of(&connection),
                    credentials: token_bundle(NEW_TOKEN),
                }),
                None,
            )
            .await
            .expect("the Hub verifies the new token");

        assert!(
            first.wait_peer_closed(CLOSE_WAIT).await,
            "the stream opened under the old token is closed"
        );
        let second = hub.next_stream(EVENT_WAIT).await;
        assert_eq!(second.request.header("authorization"), Some(NEW_BEARER));
        assert_eq!(second.query(), cursor("c1"));
        second.replay_then_ready("c2", &[add("d/during.bin")]);

        watch.created("d/during.bin").await;
        sentinel(&second, "c3", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1")]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
    })
    .await;
}

// === A watch that joins while the stream is reconnecting ===

/// Bring a connection to the point where its one stream has ended and its
/// reopen was answered `503` with a `Retry-After` of three seconds: the
/// first watch is live on `d/` and has received the change at cursor `c1`.
async fn held_off_reconnect(hub: &EventsHub, layer: &LayerHandle) -> Watch {
    let (mut watch, first) = open(hub, layer, "d/", recursive()).await;
    first.changes("c1", &[add("d/live.bin")]);
    watch.created("d/live.bin").await;
    hub.answer_next_stream(retry_after("3"));
    first.finish();
    assert!(
        hub.wait_for_answers(EVENTS_PATH, 2, EVENT_WAIT).await,
        "the reopen is answered"
    );
    watch
}

/// A watch that joins while the stream is waiting to reopen returns at
/// once, sends nothing, and receives the replay of the resume.
#[tokio::test]
async fn a_watch_that_joins_during_a_reconnect_sends_nothing_and_receives_the_replay() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let mut first = held_off_reconnect(&hub, &layer).await;

        let mut joiner = join(&layer, "d/", recursive()).await;
        assert_eq!(
            hub.hits(EVENTS_PATH),
            2,
            "the joining watch sent no request of its own"
        );

        let third = hub.next_stream(EVENT_WAIT).await;
        third.replay_then_ready("c2", &[add("d/missed.bin")]);

        first.created("d/missed.bin").await;
        joiner.created("d/missed.bin").await;
        sentinel(&third, "c3", "d/~end", vec![&mut first, &mut joiner]).await;
        assert_eq!(hub.max_open_streams(), 1);
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1"), cursor("c1")]);
    })
    .await;
}

/// A watch that joins while the stream is waiting to reopen receives the
/// `Lapsed` of a resume the Hub then refuses.
#[tokio::test]
async fn a_watch_that_joins_during_a_reconnect_receives_the_lapse_of_a_refused_resume() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let mut first = held_off_reconnect(&hub, &layer).await;

        let mut joiner = join(&layer, "d/", recursive()).await;
        assert_eq!(hub.hits(EVENTS_PATH), 2);

        let third = hub.next_stream(EVENT_WAIT).await;
        third.reset();
        third.finish();
        let fourth = hub.next_stream(EVENT_WAIT).await;
        fourth.ready("c3");

        first.lapsed().await;
        joiner.lapsed().await;
        sentinel(&fourth, "c4", "d/~end", vec![&mut first, &mut joiner]).await;
        assert_event_queries(
            &hub,
            &[
                EventQuery::NoQuery,
                cursor("c1"),
                cursor("c1"),
                EventQuery::NoQuery,
            ],
        );
    })
    .await;
}

// === 503 and Retry-After ===

/// A `503` to a first open is `ResourceExhausted` naming the delay the Hub
/// asked for, and further first opens are refused locally until then.
#[tokio::test]
async fn a_503_at_open_is_resource_exhausted_and_holds_further_opens() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(retry_after("100"));

        let first = open_refused(&layer, "d/").await;
        assert_eq!(first.code(), ErrorCode::ResourceExhausted, "{first}");
        assert!((95..=100).contains(&named_delay(&first)), "{first}");
        assert_eq!(hub.hits(EVENTS_PATH), 1);

        let second = open_refused(&layer, "elsewhere/").await;
        assert_eq!(second.code(), ErrorCode::ResourceExhausted, "{second}");
        assert!((95..=100).contains(&named_delay(&second)), "{second}");
        assert_eq!(
            hub.hits(EVENTS_PATH),
            1,
            "an open inside the delay sends nothing"
        );
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// A `Retry-After` longer than the plugin honours is named as the longest
/// it does.
#[tokio::test]
async fn a_retry_after_past_the_cap_is_named_as_the_cap() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(retry_after("86400"));

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::ResourceExhausted, "{error}");
        assert_eq!(named_delay(&error), 120, "{error}");
    })
    .await;
}

/// A `503` to a reopen is waited out for as long as the Hub asked and never
/// reaches the watch.
#[tokio::test]
async fn a_503_on_reconnect_waits_retry_after_and_delivers_no_error() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;
        first.changes("c1", &[add("d/live.bin")]);
        watch.created("d/live.bin").await;

        hub.answer_next_stream(retry_after("5"));
        first.finish();
        let third = hub.next_stream(EVENT_WAIT).await;

        // A lower bound only: the request after the `503` was read no
        // sooner than the delay after the `503` began to be written.
        let waited = third.request.read_at.duration_since(hub.answered_at(1));
        assert!(
            waited >= Duration::from_secs(5),
            "the reopen came {waited:?} after the 503"
        );
        assert_eq!(third.query(), cursor("c1"));
        third.ready("c1");

        sentinel(&third, "c2", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c1"), cursor("c1")]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
    })
    .await;
}

// === Errors at open ===

/// An events `404` is classified by one bucket lookup. A bucket that exists
/// means the route is not being served; until that has persisted the open
/// answers `Transient`.
#[tokio::test]
async fn an_events_404_on_an_existing_bucket_is_transient_at_first() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(status_answer(404, &[]));

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::Transient, "{error}");
        assert_eq!(
            hub.wire(),
            vec![
                format!("GET {WHOAMI_PATH}"),
                format!("GET {EVENTS_PATH}"),
                format!("GET {INFO_PATH}"),
            ]
        );
        let lookup = &hub.captures()[2];
        assert_eq!(lookup.target, INFO_PATH);
        assert_eq!(lookup.header("authorization"), Some(BEARER));
    })
    .await;
}

/// An events `404` on a bucket the lookup does not find either is the
/// bucket missing.
#[tokio::test]
async fn a_missing_bucket_answers_not_found() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(status_answer(404, &[]));
        hub.answer_bucket_info(vec![status_answer(404, &[])]);

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::NotFound, "{error}");
        assert_eq!(hub.hits(EVENTS_PATH), 1);
        assert_eq!(hub.hits(INFO_PATH), 1);
    })
    .await;
}

/// A `405` says the route does not answer as a feed without any doubt about
/// the bucket, so no lookup is made.
#[tokio::test]
async fn an_events_405_is_transient_at_first_and_reads_no_bucket_info() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(status_answer(405, &[("allow", "POST")]));

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::Transient, "{error}");
        assert_eq!(hub.hits(EVENTS_PATH), 1);
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// A `200` that is not an event stream is not a feed, whatever its body.
#[tokio::test]
async fn an_answer_that_is_not_an_event_stream_is_transient_at_first() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(ScriptedResponse {
            status: 200,
            headers: vec![("content-type".into(), "text/html; charset=utf-8".into())],
            body: b"<html>event: ready\ndata: {\"cursor\":\"c0\"}\n\n</html>".to_vec(),
        });

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::Transient, "{error}");
        assert_eq!(hub.hits(EVENTS_PATH), 1);
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// A stream that ends before `ready` established nothing.
#[tokio::test]
async fn a_stream_that_ends_before_ready_answers_transient() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let call = watch_call(&layer, bucket_address("d/"), recursive(), None);
        let scripted = async {
            let conn = hub.next_stream(EVENT_WAIT).await;
            conn.ping();
            conn.finish();
        };

        let (result, ()) = tokio::join!(call, scripted);

        let error = result.expect_err("no `ready`, no watch");
        assert_eq!(error.code(), ErrorCode::Transient, "{error}");
        assert_eq!(hub.hits(EVENTS_PATH), 1, "a first open is not retried");
    })
    .await;
}

/// A `401` to a request that carried the connection's token is the token
/// refused.
#[tokio::test]
async fn a_refused_token_answers_auth_required() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(status_answer(401, &[]));

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::AuthRequired, "{error}");
        let requests = hub.events_requests();
        assert_eq!(requests.len(), 1, "a refused token is not retried");
        assert_eq!(requests[0].header("authorization"), Some(BEARER));
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// A `403` is the token not permitted to read the bucket.
#[tokio::test]
async fn a_forbidden_bucket_answers_permission_denied() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        hub.answer_next_stream(status_answer(403, &[]));

        let error = open_refused(&layer, "d/").await;

        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error}");
        assert_eq!(hub.hits(EVENTS_PATH), 1);
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// A connection whose token the Hub rejected at add time holds no token.
/// It advertises the watch, as every tokened bucket root does, and opens no
/// stream: a request without a token would be the anonymous stream of a
/// public bucket, which the plugin does not serve. The call answers
/// `AuthRequired` before any events request, here on a bucket whose events
/// route would have served one.
#[tokio::test]
async fn a_parked_connection_opens_no_stream_and_answers_auth_required_before_any_request() {
    within_budget(async {
        let hub = EventsHub::start();
        hub.answer_whoami(status_answer(401, &[]));
        let (layer, connection) = connect(&hub, Some(TOKEN), Vec::new()).await;
        assert!(
            matches!(
                connection.auth_state,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "a rejected token parks the connection: {:?}",
            connection.auth_state
        );

        let call = watch_call(&layer, bucket_address("d/"), recursive(), None);
        // Were an events request sent, the Hub would answer it `ready`.
        let serving = async {
            let mut served = Vec::new();
            loop {
                if let Some(conn) = hub.try_next_stream(EVENT_WAIT).await {
                    conn.ready("c0");
                    served.push(conn);
                }
            }
        };
        let outcome = tokio::select! {
            outcome = call => outcome,
            () = serving => unreachable!(),
        };
        let error = match outcome {
            Ok(_) => panic!("a connection without a token must not be served a stream"),
            Err(error) => error,
        };

        assert_eq!(error.code(), ErrorCode::AuthRequired, "{error}");
        assert!(
            error
                .message()
                .contains("holds no token the Hub has accepted"),
            "{error}"
        );
        assert_eq!(
            error.next_action(),
            Some("supply a token with update_connection_credentials"),
            "{error}"
        );
        assert_eq!(hub.events_requests().len(), 0, "{:?}", hub.wire());
        assert_eq!(hub.hits(INFO_PATH), 0);
        assert!(
            matches!(
                listed_auth_state(&layer, &connection).await,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "the refusal drives no authentication"
        );
    })
    .await;
}

// === Errors after the watch opened ===

/// A reopen the Hub answers `401` under the connection's current token ends
/// every watch on the connection with `AuthRequired`.
#[tokio::test]
async fn a_refused_reconnect_ends_every_watch_with_auth_required() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut left, first) = open(&hub, &layer, "left/", recursive()).await;
        let mut right = join(&layer, "right/", recursive()).await;

        hub.answer_next_stream(status_answer(401, &[]));
        first.finish();

        for watch in [&mut left, &mut right] {
            let error = watch.error().await;
            assert_eq!(error.code(), ErrorCode::AuthRequired, "{error}");
            watch.ended(EVENT_WAIT).await;
        }
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c0")]);
        assert_eq!(
            hub.events_requests()[1].header("authorization"),
            Some(BEARER)
        );
    })
    .await;
}

/// A reopen the Hub answers `403` ends every watch with `PermissionDenied`.
#[tokio::test]
async fn a_forbidden_reconnect_ends_every_watch_with_permission_denied() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut left, first) = open(&hub, &layer, "left/", recursive()).await;
        let mut right = join(&layer, "right/", recursive()).await;

        hub.answer_next_stream(status_answer(403, &[]));
        first.finish();

        for watch in [&mut left, &mut right] {
            let error = watch.error().await;
            assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error}");
            watch.ended(EVENT_WAIT).await;
        }
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c0")]);
    })
    .await;
}

/// A reopen the Hub answers with a server error is tried again; the watch
/// sees neither an error nor a `Lapsed`.
#[tokio::test]
async fn a_transient_reconnect_failure_is_retried_and_reports_no_error() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        hub.answer_next_stream(status_answer(500, &[]));
        first.finish();
        let third = hub.next_stream(EVENT_WAIT).await;
        third.ready("c0");

        sentinel(&third, "c1", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c0"), cursor("c0")]);
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
        assert_eq!(hub.hits(INFO_PATH), 0);
    })
    .await;
}

/// One `404` to a reopen, on a bucket the lookup still finds, is an outage
/// like any other: it is retried and the watch sees nothing.
#[tokio::test]
async fn a_single_404_on_reconnect_is_retried_and_reports_no_error() {
    within_budget(async {
        let logs = ThreadLogs::start();
        let hub = EventsHub::start();
        let (layer, _) = tokened(&hub).await;
        let (mut watch, first) = open(&hub, &layer, "d/", recursive()).await;

        hub.answer_next_stream(status_answer(404, &[]));
        first.finish();
        let third = hub.next_stream(EVENT_WAIT).await;
        third.ready("c0");

        sentinel(&third, "c1", "d/~end", vec![&mut watch]).await;
        assert_event_queries(&hub, &[EventQuery::NoQuery, cursor("c0"), cursor("c0")]);
        assert_eq!(hub.hits(INFO_PATH), 1, "one lookup classified the 404");
        assert_eq!(lapse_reasons(&logs), Vec::<String>::new());
    })
    .await;
}

// === Promotion ===

/// A connection parked by a rejected rotation keeps the token it proved
/// earlier, and its watch is served under that token. Opening the watch and
/// receiving from it leave the connection parked: `watch_directory` promotes
/// nothing. That the stream's accepted requests are credited to no
/// operation at all is shown by the unit test beside `BucketWatch`.
#[tokio::test]
async fn a_watch_on_a_connection_parked_by_a_rejected_rotation_is_served_and_leaves_it_parked() {
    within_budget(async {
        let hub = EventsHub::start();
        let (layer, connection) = tokened(&hub).await;
        hub.answer_whoami(status_answer(401, &[]));
        let refused = layer
            .update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: key_of(&connection),
                    credentials: token_bundle(NEW_TOKEN),
                }),
                None,
            )
            .await
            .expect_err("the Hub rejects the new token");
        assert_eq!(refused.code(), ErrorCode::AuthRequired, "{refused}");
        assert!(matches!(
            listed_auth_state(&layer, &connection).await,
            ConnectionAuthState::AwaitingAuth { .. }
        ));

        let (mut watch, conn) = open(&hub, &layer, "d/", recursive()).await;
        assert_eq!(
            conn.request.header("authorization"),
            Some(BEARER),
            "the stream is opened under the token the connection proved"
        );
        conn.changes("c1", &[add("d/a.bin")]);
        watch.created("d/a.bin").await;

        assert!(
            matches!(
                listed_auth_state(&layer, &connection).await,
                ConnectionAuthState::AwaitingAuth { .. }
            ),
            "opening a watch and receiving from it promote nothing"
        );
    })
    .await;
}
