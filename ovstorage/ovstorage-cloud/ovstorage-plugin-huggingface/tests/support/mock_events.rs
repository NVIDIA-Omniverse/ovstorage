// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A scripted Hub for the Storage Bucket watch tests: one loopback listener
//! that serves the bucket's change feed as a response it keeps open.
//!
//! [`ovstorage_plugin_test::Responder`] answers every request with one
//! pre-baked burst and a close, so it cannot write a response head and then
//! frames over time, and the events route has to be on the Hub's own origin.
//! [`EventsHub`] therefore serves the four routes a bucket watch test
//! reaches: the token verify, the bucket lookup, the bucket tree and the
//! events route. Anything else is `404`.
//!
//! An events request is answered by the next fixed answer a test queued
//! ([`EventsHub::answer_next_stream`]), or, when none is queued, by a held
//! stream: the listener writes the response head and hands the test an
//! [`EventsConn`], through which the test writes frames. Every helper writes
//! exactly one HTTP chunk, and the payloads are the bytes the Hub was
//! recorded sending.
//!
//! Each connection has a thread that reads its request, and a held stream
//! has a second one that writes what the test queues, in order, so a test
//! can script a delay between two frames ([`EventsConn::after`]) without
//! blocking the runtime the plugin runs on. Every wait a test makes on the
//! fixture is an async poll with a bound.

use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use ovstorage_plugin::Url;
use ovstorage_plugin_test::{PollingListener, ScriptedResponse};

/// `GET` — the credential verify a tokened add spends.
pub const WHOAMI_PATH: &str = "/api/whoami-v2";
/// `GET` — the bucket lookup the watch makes after an events `404`.
pub const INFO_PATH: &str = "/api/buckets/acme/demo";
/// `GET` — the bucket's tree, the prefix of every tree page.
pub const TREE_PATH: &str = "/api/buckets/acme/demo/tree";
/// `GET` — the bucket's change feed.
pub const EVENTS_PATH: &str = "/api/buckets/acme/demo/events";

/// The instant the fixture's clock starts at: the `Date` of a stream's head
/// is this plus the time since the fixture started. It is not the host's
/// clock, so nothing a test asserts can depend on the two agreeing.
const HUB_CLOCK_BASE_UNIX_SECS: u64 = 1_794_589_200;

/// How long a held stream nobody finished stays open. It frees the
/// connection's threads; it bounds no test.
const LEAKED_STREAM_BACKSTOP: Duration = Duration::from_secs(300);
/// How often a fixture thread that waits looks at its stop signal.
const THREAD_POLL: Duration = Duration::from_millis(50);
/// How often an async wait on the fixture looks again.
const WAIT_POLL: Duration = Duration::from_millis(5);

// === Payloads: the bytes the Hub was recorded sending ===

fn json_string(text: &str) -> String {
    serde_json::to_string(text).expect("a string serializes")
}

/// `event: ready` carrying `cursor`.
pub fn ready_payload(cursor: &str) -> String {
    format!(
        "event: ready\ndata: {{\"cursor\":{}}}\n\n",
        json_string(cursor)
    )
}

/// `event: ready` with no cursor.
pub fn ready_without_cursor_payload() -> String {
    "event: ready\ndata: {}\n\n".to_string()
}

/// `event: changes` carrying `cursor` and `entries`, each an entry object
/// already spelled as JSON (see [`add_entry`] and its neighbours).
pub fn changes_payload(cursor: &str, entries: &[String]) -> String {
    format!(
        "event: changes\ndata: {{\"cursor\":{},\"changes\":[{}]}}\n\n",
        json_string(cursor),
        entries.join(",")
    )
}

/// The comment line the Hub sends every 30 seconds.
pub fn ping_payload() -> String {
    ": ping\n\n".to_string()
}

/// The Hub's refusal of a resume point.
pub fn reset_payload() -> String {
    "event: reset\ndata: {\"reason\":\"cursor_too_old\"}\n\n".to_string()
}

/// The Hub's notice that it is about to end the stream.
pub fn reconnect_payload(cursor: &str) -> String {
    format!(
        "event: reconnect\ndata: {{\"cursor\":{}}}\n\n",
        json_string(cursor)
    )
}

/// The timestamps the entries built by [`add`] and [`update`] carry.
pub const ENTRY_UPLOADED_AT: &str = "2026-11-13T12:22:43.209Z";
pub const ENTRY_MTIME: &str = "2026-11-13T12:20:50.779Z";
/// The Xet hash the entries built by [`add`] and [`update`] carry.
pub const ENTRY_XET_HASH: &str = "5823a70f3c477d069042ba02dd7b4f49e0b0d6bda27e4afb30e1843c54abc578";
/// The size the entries built by [`add`] carry.
pub const ENTRY_SIZE: u64 = 9;

/// An `add` entry in the field order the Hub sends.
pub fn add_entry(path: &str, size: u64, xet_hash: &str, uploaded_at: &str, mtime: &str) -> String {
    format!(
        "{{\"path\":{},\"op\":\"add\",\"size\":{size},\"xetHash\":{},\"uploadedAt\":{},\
         \"mtime\":{},\"mtimeNanos\":0}}",
        json_string(path),
        json_string(xet_hash),
        json_string(uploaded_at),
        json_string(mtime)
    )
}

/// An `add` entry for `path` with the fixed size, hash and timestamps.
pub fn add(path: &str) -> String {
    add_entry(
        path,
        ENTRY_SIZE,
        ENTRY_XET_HASH,
        ENTRY_UPLOADED_AT,
        ENTRY_MTIME,
    )
}

/// An `update` entry naming new content: the hash, the size and the upload
/// time, and no mtime.
pub fn update_entry(path: &str, size: u64, xet_hash: &str, uploaded_at: &str) -> String {
    format!(
        "{{\"path\":{},\"op\":\"update\",\"size\":{size},\"xetHash\":{},\"uploadedAt\":{}}}",
        json_string(path),
        json_string(xet_hash),
        json_string(uploaded_at)
    )
}

/// An `update` entry for `path` with the fixed hash and upload time.
pub fn update(path: &str) -> String {
    update_entry(path, ENTRY_SIZE, ENTRY_XET_HASH, ENTRY_UPLOADED_AT)
}

/// An `update` entry whose mtime was cleared, as the Hub sends it.
pub fn update_cleared_mtime_entry(path: &str, uploaded_at: &str) -> String {
    format!(
        "{{\"path\":{},\"op\":\"update\",\"uploadedAt\":{},\"mtime\":null,\"mtimeNanos\":null}}",
        json_string(path),
        json_string(uploaded_at)
    )
}

/// A `delete` entry, which carries only the path and the operation.
pub fn delete(path: &str) -> String {
    format!("{{\"path\":{},\"op\":\"delete\"}}", json_string(path))
}

// === Captured requests ===

/// One request the fixture read.
#[derive(Clone, Debug)]
pub struct EventsRequest {
    /// The request line as it was sent, without its line ending.
    pub request_line: String,
    pub method: String,
    /// The request-target, verbatim: the path and, when one was sent, the
    /// `?` and the query.
    pub target: String,
    /// The path, without the query.
    pub path: String,
    /// The decoded query pairs, in wire order.
    pub query: Vec<(String, String)>,
    pub headers: Vec<(String, String)>,
    /// When the fixture had read the request head.
    pub read_at: Instant,
    /// Set once the fixture has answered: for a fixed answer, the instant
    /// it began writing it; for a held stream, the instant its head was
    /// written. `None` until then.
    pub answered_at: Option<Instant>,
}

impl EventsRequest {
    /// Header lookup, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// How one events request named its starting point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EventQuery {
    /// The target is the events path alone, with no `?`.
    NoQuery,
    /// Exactly one pair, `cursor`, with this decoded value.
    Cursor(String),
    /// Anything else, with the request-target as sent.
    Other(String),
}

impl EventQuery {
    fn of(request: &EventsRequest) -> Self {
        if request.target == EVENTS_PATH {
            return Self::NoQuery;
        }
        match request.query.as_slice() {
            [(name, value)] if name == "cursor" => Self::Cursor(value.clone()),
            _ => Self::Other(request.target.clone()),
        }
    }
}

// === The fixture ===

struct State {
    captures: Vec<EventsRequest>,
    whoami: ScriptedResponse,
    /// The bucket lookup's answers, in order; the last repeats.
    info: Vec<ScriptedResponse>,
    info_served: usize,
    tree: ScriptedResponse,
    /// Fixed answers for the next events requests, in order.
    queued: VecDeque<ScriptedResponse>,
    /// Held streams no test has taken yet.
    streams: VecDeque<EventsConn>,
    /// Every accepted socket, so dropping the fixture closes them all.
    sockets: Vec<TcpStream>,
    open_streams: usize,
    max_open_streams: usize,
}

struct Shared {
    started: Instant,
    stop: AtomicBool,
    state: Mutex<State>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::Acquire)
    }

    /// The fixture's clock, as an HTTP date.
    fn date(&self) -> String {
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(HUB_CLOCK_BASE_UNIX_SECS);
        httpdate::fmt_http_date(base + self.started.elapsed())
    }
}

/// The scripted Hub. Dropping it closes every connection.
pub struct EventsHub {
    origin: String,
    shared: Arc<Shared>,
}

fn json_answer(status: u16, body: &str) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: vec![("content-type".into(), "application/json".into())],
        body: body.as_bytes().to_vec(),
    }
}

/// A bodiless answer with `status` and `headers`.
pub fn status_answer(status: u16, headers: &[(&str, &str)]) -> ScriptedResponse {
    ScriptedResponse {
        status,
        headers: headers
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect(),
        body: Vec::new(),
    }
}

impl EventsHub {
    /// Bind a loopback listener and start serving. The token verify answers
    /// `200`, the bucket lookup answers `200`, the tree is empty, and every
    /// events request is a held stream until a test queues a fixed answer.
    pub fn start() -> Self {
        let listener = PollingListener::bind_loopback().expect("the events hub binds loopback");
        let origin = format!(
            "http://{}",
            listener
                .local_addr()
                .expect("the events hub has an address")
        );
        let shared = Arc::new(Shared {
            started: Instant::now(),
            stop: AtomicBool::new(false),
            state: Mutex::new(State {
                captures: Vec::new(),
                whoami: json_answer(200, r#"{"name":"tester"}"#),
                info: vec![json_answer(
                    200,
                    r#"{"id":"acme/demo","private":true,"repoType":"bucket"}"#,
                )],
                info_served: 0,
                tree: json_answer(200, "[]"),
                queued: VecDeque::new(),
                streams: VecDeque::new(),
                sockets: Vec::new(),
                open_streams: 0,
                max_open_streams: 0,
            }),
        });
        let accepting = shared.clone();
        thread::Builder::new()
            .name("events-hub-accept".into())
            .spawn(move || {
                while let Ok(Some((socket, _))) = listener.accept_while(|| !accepting.stopped()) {
                    if let Ok(clone) = socket.try_clone() {
                        accepting.state().sockets.push(clone);
                    }
                    let shared = accepting.clone();
                    let _ = thread::Builder::new()
                        .name("events-hub-conn".into())
                        .spawn(move || serve(&shared, socket));
                }
            })
            .expect("the events hub starts its accept thread");
        Self { origin, shared }
    }

    /// The Hub origin, `http://127.0.0.1:<port>` with no trailing slash: the
    /// value a connection's `endpoint` is configured with.
    pub fn origin(&self) -> &str {
        &self.origin
    }

    /// Replace the answer of the token verify.
    pub fn answer_whoami(&self, answer: ScriptedResponse) {
        self.shared.state().whoami = answer;
    }

    /// Replace the bucket lookup's answers: one per hit, in order, the last
    /// repeating.
    pub fn answer_bucket_info(&self, answers: Vec<ScriptedResponse>) {
        assert!(!answers.is_empty(), "the bucket lookup needs an answer");
        let mut state = self.shared.state();
        state.info = answers;
        state.info_served = 0;
    }

    /// Replace the entries every tree page answers with.
    pub fn list_entries(&self, entries: &serde_json::Value) {
        self.shared.state().tree = json_answer(200, &entries.to_string());
    }

    /// Answer the next events request that has no fixed answer queued yet
    /// with `answer` and a close, in place of a held stream.
    pub fn answer_next_stream(&self, answer: ScriptedResponse) {
        self.shared.state().queued.push_back(answer);
    }

    /// Every request read so far, in order.
    pub fn captures(&self) -> Vec<EventsRequest> {
        self.shared.state().captures.clone()
    }

    /// How many requests were read for exactly `path`, whatever their query.
    pub fn hits(&self, path: &str) -> usize {
        self.shared
            .state()
            .captures
            .iter()
            .filter(|request| request.path == path)
            .count()
    }

    /// Every request read so far, as `METHOD path`.
    pub fn wire(&self) -> Vec<String> {
        self.shared
            .state()
            .captures
            .iter()
            .map(|request| format!("{} {}", request.method, request.path))
            .collect()
    }

    /// The events requests read so far, in order.
    pub fn events_requests(&self) -> Vec<EventsRequest> {
        self.shared
            .state()
            .captures
            .iter()
            .filter(|request| request.path == EVENTS_PATH)
            .cloned()
            .collect()
    }

    /// How each events request read so far named its starting point.
    pub fn event_queries(&self) -> Vec<EventQuery> {
        self.events_requests().iter().map(EventQuery::of).collect()
    }

    /// The `answered_at` of the `index`th events request (zero-based).
    pub fn answered_at(&self, index: usize) -> Instant {
        self.events_requests()
            .get(index)
            .and_then(|request| request.answered_at)
            .unwrap_or_else(|| panic!("events request {index} has no answer yet"))
    }

    /// How many held streams are open now: the head is written and neither
    /// side has closed.
    pub fn open_streams(&self) -> usize {
        self.shared.state().open_streams
    }

    /// The most held streams that were ever open at once.
    pub fn max_open_streams(&self) -> usize {
        self.shared.state().max_open_streams
    }

    /// Wait until `count` requests for exactly `path` have been answered.
    /// Returns whether they were within `timeout`.
    pub async fn wait_for_answers(&self, path: &str, count: usize, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            let answered = self
                .shared
                .state()
                .captures
                .iter()
                .filter(|request| request.path == path && request.answered_at.is_some())
                .count();
            if answered >= count {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(WAIT_POLL).await;
        }
    }

    /// The next held stream no test has taken, if one arrives within
    /// `timeout`.
    pub async fn try_next_stream(&self, timeout: Duration) -> Option<EventsConn> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(conn) = self.shared.state().streams.pop_front() {
                return Some(conn);
            }
            if Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(WAIT_POLL).await;
        }
    }

    /// The next held stream no test has taken. Panics, naming every request
    /// read so far, when none arrives within `timeout`.
    pub async fn next_stream(&self, timeout: Duration) -> EventsConn {
        match self.try_next_stream(timeout).await {
            Some(conn) => conn,
            None => panic!(
                "no events stream was opened within {timeout:?}; requests so far: {:?}",
                self.captures()
                    .iter()
                    .map(|request| request.request_line.clone())
                    .collect::<Vec<_>>()
            ),
        }
    }
}

impl Drop for EventsHub {
    fn drop(&mut self) {
        self.shared.stop.store(true, Ordering::Release);
        for socket in self.shared.state().sockets.drain(..) {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
}

// === One connection ===

/// The first byte of a TLS handshake record.
const TLS_HANDSHAKE: u8 = 0x16;

/// Read one request head. `None` when the peer closed, the head never
/// completed, or the peer opened TLS: this fixture speaks plaintext, and
/// refusing the handshake at once fails a client that was configured with
/// an `https` endpoint instead of leaving it to wait for an answer.
fn read_head(socket: &mut TcpStream) -> Option<String> {
    let mut raw = Vec::new();
    let mut buffer = [0u8; 2048];
    while !raw.windows(4).any(|window| window == b"\r\n\r\n") {
        match socket.read(&mut buffer) {
            Ok(0) | Err(_) => return None,
            Ok(_) if raw.is_empty() && buffer[0] == TLS_HANDSHAKE => return None,
            Ok(read) => raw.extend_from_slice(&buffer[..read]),
        }
    }
    Some(String::from_utf8_lossy(&raw).into_owned())
}

fn parse_head(head: &str, read_at: Instant) -> Option<EventsRequest> {
    let mut lines = head.split("\r\n");
    let request_line = lines.next()?.to_string();
    let mut parts = request_line.split(' ');
    let method = parts.next()?.to_string();
    let target = parts.next()?.to_string();
    // Parsed under a placeholder origin, so the path and the query are
    // split by the URL rules the client encoded under.
    let url = Url::parse(&format!("http://hub{target}")).ok()?;
    let headers = lines
        .take_while(|line| !line.is_empty())
        .filter_map(|line| line.split_once(':'))
        .map(|(name, value)| (name.trim().to_string(), value.trim().to_string()))
        .collect();
    Some(EventsRequest {
        request_line,
        method,
        path: url.path().to_string(),
        query: url
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect(),
        target,
        headers,
        read_at,
        answered_at: None,
    })
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        410 => "Gone",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ => "Scripted",
    }
}

/// Write `answer` whole, declare the connection closed, and close it.
fn write_fixed(socket: &mut TcpStream, answer: &ScriptedResponse) {
    let mut head = format!("HTTP/1.1 {} {}\r\n", answer.status, reason(answer.status));
    for (name, value) in &answer.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    head.push_str(&format!(
        "content-length: {}\r\nconnection: close\r\n\r\n",
        answer.body.len()
    ));
    let mut bytes = head.into_bytes();
    bytes.extend_from_slice(&answer.body);
    let _ = socket.write_all(&bytes);
    let _ = socket.flush();
}

/// What the route of `request` answers: a fixed answer, or `None` for a
/// held events stream.
fn route(shared: &Shared, request: &EventsRequest) -> Option<ScriptedResponse> {
    let mut state = shared.state();
    if request.method != "GET" {
        return Some(status_answer(404, &[]));
    }
    if request.path == WHOAMI_PATH {
        Some(state.whoami.clone())
    } else if request.path == INFO_PATH {
        let index = state.info_served.min(state.info.len() - 1);
        state.info_served += 1;
        Some(state.info[index].clone())
    } else if request.path == TREE_PATH || request.path.starts_with(&format!("{TREE_PATH}/")) {
        Some(state.tree.clone())
    } else if request.path == EVENTS_PATH {
        state.queued.pop_front()
    } else {
        Some(status_answer(404, &[]))
    }
}

fn serve(shared: &Arc<Shared>, mut socket: TcpStream) {
    let request = read_head(&mut socket).and_then(|head| parse_head(&head, Instant::now()));
    let Some(request) = request else {
        // The fixture keeps a handle on every socket, so the connection is
        // closed here and not by the drop.
        let _ = socket.shutdown(Shutdown::Both);
        return;
    };
    let index = {
        let mut state = shared.state();
        state.captures.push(request.clone());
        state.captures.len() - 1
    };
    match route(shared, &request) {
        Some(answer) => {
            // Stamped before the write: the client cannot have the answer
            // earlier than this, so a delay measured from it is a lower
            // bound on what the client waited.
            let began = Instant::now();
            write_fixed(&mut socket, &answer);
            shared.state().captures[index].answered_at = Some(began);
            let _ = socket.shutdown(Shutdown::Both);
        }
        None => hold(shared, socket, request, index),
    }
}

/// How a held stream stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    Open,
    /// The fixture ended it, with `finish` or `abort`.
    Ended,
    /// The client closed it first.
    PeerClosed,
}

struct Link {
    shared: Arc<Shared>,
    held: Mutex<Held>,
}

impl Link {
    fn held(&self) -> Held {
        *self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Move an open stream to `to` and count it closed. A stream that
    /// already ended keeps how it ended.
    fn close_as(&self, to: Held) {
        let mut held = self.held.lock().unwrap_or_else(PoisonError::into_inner);
        if *held == Held::Open {
            // The count moves before the new standing is visible, so a test
            // that waited for the close reads the count already lowered.
            {
                let mut state = self.shared.state();
                state.open_streams = state.open_streams.saturating_sub(1);
            }
            *held = to;
        }
    }
}

enum Command {
    /// One HTTP chunk holding these bytes.
    Chunk(Vec<u8>),
    /// Wait this long before the next command.
    Delay(Duration),
    /// The terminal chunk, then a close.
    Finish,
    /// A close in the middle of the body.
    Abort,
}

/// Serve a held stream: write the head, hand the test its [`EventsConn`],
/// then watch for the client closing the connection.
fn hold(shared: &Arc<Shared>, mut socket: TcpStream, mut request: EventsRequest, index: usize) {
    let head = format!(
        "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ncache-control: no-cache\r\n\
         date: {}\r\ntransfer-encoding: chunked\r\nconnection: keep-alive\r\n\r\n",
        shared.date()
    );
    if socket.write_all(head.as_bytes()).is_err() {
        return;
    }
    let Ok(writer_socket) = socket.try_clone() else {
        return;
    };
    let answered_at = Instant::now();
    request.answered_at = Some(answered_at);
    let link = Arc::new(Link {
        shared: shared.clone(),
        held: Mutex::new(Held::Open),
    });
    let (commands, queue) = mpsc::channel();
    {
        let mut state = shared.state();
        state.captures[index].answered_at = Some(answered_at);
        state.open_streams += 1;
        state.max_open_streams = state.max_open_streams.max(state.open_streams);
        state.streams.push_back(EventsConn {
            request,
            commands,
            link: link.clone(),
        });
    }
    let writer_link = link.clone();
    let _ = thread::Builder::new()
        .name("events-hub-write".into())
        .spawn(move || write_commands(&writer_link, writer_socket, &queue));

    // The client sends nothing after its request, so a read that returns is
    // the client closing the connection.
    let _ = socket.set_read_timeout(Some(THREAD_POLL));
    let opened = Instant::now();
    let mut buffer = [0u8; 64];
    loop {
        if shared.stopped() || link.held() != Held::Open {
            break;
        }
        if opened.elapsed() >= LEAKED_STREAM_BACKSTOP {
            link.close_as(Held::Ended);
            break;
        }
        match socket.read(&mut buffer) {
            Ok(0) => {
                link.close_as(Held::PeerClosed);
                break;
            }
            Ok(_) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    ErrorKind::WouldBlock | ErrorKind::TimedOut | ErrorKind::Interrupted
                ) => {}
            Err(_) => {
                link.close_as(Held::PeerClosed);
                break;
            }
        }
    }
    let _ = socket.shutdown(Shutdown::Both);
}

fn write_commands(link: &Link, mut socket: TcpStream, queue: &mpsc::Receiver<Command>) {
    // The loop ends when the test drops its `EventsConn`; the stream then
    // stays open until the client or the fixture closes it.
    while let Ok(command) = queue.recv() {
        match command {
            Command::Chunk(bytes) => {
                let mut chunk = format!("{:x}\r\n", bytes.len()).into_bytes();
                chunk.extend_from_slice(&bytes);
                chunk.extend_from_slice(b"\r\n");
                let _ = socket.write_all(&chunk);
                let _ = socket.flush();
            }
            Command::Delay(delay) => {
                let until = Instant::now() + delay;
                while Instant::now() < until && !link.shared.stopped() {
                    thread::sleep(THREAD_POLL.min(until.saturating_duration_since(Instant::now())));
                }
            }
            Command::Finish => {
                let _ = socket.write_all(b"0\r\n\r\n");
                let _ = socket.flush();
                link.close_as(Held::Ended);
                let _ = socket.shutdown(Shutdown::Both);
                return;
            }
            Command::Abort => {
                link.close_as(Held::Ended);
                let _ = socket.shutdown(Shutdown::Both);
                return;
            }
        }
    }
}

/// One held events stream: the request that opened it, and the frames the
/// test writes to it. Every helper queues its write and returns at once;
/// the writes are made in order. Dropping the value leaves the stream open.
pub struct EventsConn {
    /// The request that opened the stream. `answered_at` is when its head
    /// was written.
    pub request: EventsRequest,
    commands: mpsc::Sender<Command>,
    link: Arc<Link>,
}

impl EventsConn {
    fn send(&self, command: Command) -> &Self {
        // A stream that already ended has no writer; the write is dropped,
        // as a write to a closed connection is.
        let _ = self.commands.send(command);
        self
    }

    /// How this request named its starting point.
    pub fn query(&self) -> EventQuery {
        EventQuery::of(&self.request)
    }

    /// Write `bytes` as one chunk: the bytes as given, for a frame split
    /// over chunks or spelled with other line endings.
    pub fn raw(&self, bytes: &[u8]) -> &Self {
        self.send(Command::Chunk(bytes.to_vec()))
    }

    /// Write several payloads in one chunk.
    pub fn chunk(&self, payloads: &[String]) -> &Self {
        self.raw(payloads.concat().as_bytes())
    }

    pub fn ready(&self, cursor: &str) -> &Self {
        self.chunk(&[ready_payload(cursor)])
    }

    pub fn ready_without_cursor(&self) -> &Self {
        self.chunk(&[ready_without_cursor_payload()])
    }

    pub fn changes(&self, cursor: &str, entries: &[String]) -> &Self {
        self.chunk(&[changes_payload(cursor, entries)])
    }

    pub fn ping(&self) -> &Self {
        self.chunk(&[ping_payload()])
    }

    pub fn reset(&self) -> &Self {
        self.chunk(&[reset_payload()])
    }

    pub fn reconnect(&self, cursor: &str) -> &Self {
        self.chunk(&[reconnect_payload(cursor)])
    }

    /// A replay and the `ready` that follows it, in one chunk, as every
    /// recorded resume arrived. `ready` names the replayed cursor.
    pub fn replay_then_ready(&self, cursor: &str, entries: &[String]) -> &Self {
        self.chunk(&[changes_payload(cursor, entries), ready_payload(cursor)])
    }

    /// Make the fixture wait `delay` before its next write to this stream.
    pub fn after(&self, delay: Duration) -> &Self {
        self.send(Command::Delay(delay))
    }

    /// End the body with its terminal chunk and close the connection.
    pub fn finish(&self) {
        self.send(Command::Finish);
    }

    /// Close the connection in the middle of the body.
    pub fn abort(&self) {
        self.send(Command::Abort);
    }

    /// Whether the client closed the connection, within `timeout`, before
    /// the fixture ended the stream.
    pub async fn wait_peer_closed(&self, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            match self.link.held() {
                Held::PeerClosed => return true,
                Held::Ended => return false,
                Held::Open => {}
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(WAIT_POLL).await;
        }
    }
}
