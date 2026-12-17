// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Loopback HTTP responder for redirect-follower tests.
//!
//! Binds only `127.0.0.1`. Framing is intentionally restrictive
//! (`GET`/`PUT`/`POST`/`HEAD` with `Content-Length`, no chunked, no
//! keep-alive); deviations surface as a captured request the
//! assertion can pin. Manual framing avoids dragging an HTTP server
//! crate into the test plugin.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::PollingListener;

/// Scripted response for one [`Route`] match.
#[derive(Clone, Debug)]
pub struct ScriptedResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl ScriptedResponse {
    pub fn ok(body: &[u8]) -> Self {
        Self {
            status: 200,
            headers: vec![("content-type".into(), "application/octet-stream".into())],
            body: body.to_vec(),
        }
    }

    pub fn not_found() -> Self {
        Self {
            status: 404,
            headers: vec![],
            body: Vec::new(),
        }
    }
}

/// One match clause; matched in insertion order, first match wins.
///
/// A route built with [`Route::new`] answers every hit with the same
/// [`ScriptedResponse`]. A route built with [`Route::sequence`] answers
/// its hits in order, one response per hit, and keeps repeating the last
/// response once the list is exhausted, so a single method and path
/// prefix can script `412` then `200`, or one header set and then a
/// changed one, without swapping route tables between requests. Each
/// route owns its cursor, so two sequenced routes advance independently
/// and the insertion-order matching rule is unchanged. A route built with
/// [`Route::answering_before_body`] answers as soon as the request head has
/// been read, while the client may still be sending the body.
#[derive(Debug)]
pub struct Route {
    pub method: String,
    /// Empty path prefix matches any path under the method.
    pub path_prefix: String,
    required_header: Option<(String, String)>,
    // Never empty: both constructors reject an empty script.
    responses: Vec<ScriptedResponse>,
    // Index of the next answer to serve. Atomic so concurrent connections
    // each take a distinct step even when a route is reached outside the
    // responder's state lock.
    cursor: AtomicUsize,
    /// A hold the test placed on this route's answers; see [`Route::held`].
    gate: Option<ResponseGate>,
    /// Whether the route answers from the request head alone, before the
    /// body is read; see [`Route::answering_before_body`].
    early: bool,
    /// Holds the body drain after an early answer has been written.
    drain_gate: Option<ResponseGate>,
}

impl Clone for Route {
    /// The clone copies the script and the cursor position, then advances
    /// on its own; a route table built by cloning a template does not
    /// share progress with the template. A gate is shared, not copied: it is
    /// the test's handle, and every clone answers through it.
    fn clone(&self) -> Self {
        Self {
            method: self.method.clone(),
            path_prefix: self.path_prefix.clone(),
            required_header: self.required_header.clone(),
            responses: self.responses.clone(),
            cursor: AtomicUsize::new(self.cursor.load(Ordering::Acquire)),
            gate: self.gate.clone(),
            early: self.early,
            drain_gate: self.drain_gate.clone(),
        }
    }
}

/// A hold a test places on one route's answer. The responder reads and
/// captures the matching request as usual, then waits on the gate before
/// writing the response, so the test can act while the client under test is
/// still waiting for that answer: cancel the operation that sent it, inspect
/// the captures, race another request.
///
/// The responder never writes a held answer on its own clock. The hold ends
/// when the test calls [`Self::release`] or drops its last handle to the
/// gate (the end of the test, or a panic on the way there, poisoned lock or
/// not), so a slow test runner cannot reorder what the test is controlling
/// and a forgotten release still cannot hang a thread past the test. A
/// handle a test leaks into something that outlives it (a static, a
/// detached thread) would keep the hold forever, so a backstop of
/// [`Self::LEAKED_HOLD_BACKSTOP`] (or the one set with
/// [`Self::with_backstop`]) ends the wait, and it ends it loudly: the held
/// connection is closed with a note on stderr. A held answer is withheld;
/// an early answer is already written when its body-drain gate is reached.
/// The test-side wait,
/// [`Self::wait_requested`], is bounded by design, because its failure mode
/// is the operation under test never sending the request at all; its
/// deadline is the caller's through [`Self::wait_requested_for`], or
/// [`Self::DEFAULT_REQUEST_WAIT`].
///
/// With [`Route::answering_before_body_with_drain_gate`], the answer is
/// written before the gate is reached. The gate holds the subsequent body
/// drain, and the test releases it after observing the client's outcome.
#[derive(Clone, Debug)]
pub struct ResponseGate {
    inner: Arc<(Mutex<GateState>, Condvar)>,
    /// How long the responder holds before giving up loudly.
    backstop: Duration,
    /// Held by the test's handles only, never by the route's, for its `Drop`
    /// alone: when the last test-side handle drops, the hold ends.
    _owner: Option<Arc<ReleaseOnDrop>>,
}

#[derive(Debug, Default)]
struct GateState {
    requested: bool,
    released: bool,
}

/// The gate's state, readable even after a panic poisoned the lock: the
/// flags are plain booleans, so a poisoned guard holds nothing a reader
/// could misjudge, and refusing to read it would turn one panic into a
/// hold that never ends.
fn gate_state(state: &Mutex<GateState>) -> MutexGuard<'_, GateState> {
    state.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Releases the hold when the test's last handle goes away.
#[derive(Debug)]
struct ReleaseOnDrop(Arc<(Mutex<GateState>, Condvar)>);

impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        let (state, changed) = &*self.0;
        gate_state(state).released = true;
        changed.notify_all();
    }
}

impl Default for ResponseGate {
    fn default() -> Self {
        Self::new()
    }
}

impl ResponseGate {
    /// How long [`Self::wait_requested`] waits for the held request: long
    /// enough for a loaded test runner, short enough that an operation that
    /// never sends the request is a prompt failure.
    pub const DEFAULT_REQUEST_WAIT: Duration = Duration::from_secs(10);
    /// The backstop on the responder's hold, reached only when a test leaked
    /// its last handle instead of dropping it; see the type's documentation.
    pub const LEAKED_HOLD_BACKSTOP: Duration = Duration::from_secs(300);

    pub fn new() -> Self {
        let inner: Arc<(Mutex<GateState>, Condvar)> = Arc::default();
        Self {
            _owner: Some(Arc::new(ReleaseOnDrop(inner.clone()))),
            inner,
            backstop: Self::LEAKED_HOLD_BACKSTOP,
        }
    }

    /// The same gate with another backstop; a test of the gate itself wants
    /// a short one.
    pub fn with_backstop(mut self, backstop: Duration) -> Self {
        self.backstop = backstop;
        self
    }

    /// The route's view of the gate: it can be waited on and answered
    /// through, but holds no ownership, so a route table outliving the test
    /// never keeps the hold alive.
    fn for_route(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            backstop: self.backstop,
            _owner: None,
        }
    }

    /// Block until the request reaches its gate, for at most
    /// [`Self::DEFAULT_REQUEST_WAIT`]. A response gate follows request
    /// capture; an early-answer body-drain gate follows the written answer.
    ///
    /// # Panics
    ///
    /// Panics when no request arrives in time: the operation under test
    /// never sent the request the test expected.
    pub fn wait_requested(&self) {
        self.wait_requested_for(Self::DEFAULT_REQUEST_WAIT);
    }

    /// [`Self::wait_requested`] with the caller's deadline.
    ///
    /// # Panics
    ///
    /// Panics when no request arrives within `timeout`.
    pub fn wait_requested_for(&self, timeout: Duration) {
        let (state, arrived) = &*self.inner;
        let guard = gate_state(state);
        let (guard, outcome) = arrived
            .wait_timeout_while(guard, timeout, |state| !state.requested)
            .unwrap_or_else(PoisonError::into_inner);
        assert!(
            !outcome.timed_out() || guard.requested,
            "ResponseGate: no request reached the held route within {timeout:?}"
        );
    }

    /// Let the responder write its held answer or drain the early upload.
    pub fn release(&self) {
        let (state, changed) = &*self.inner;
        gate_state(state).released = true;
        changed.notify_all();
    }

    fn arrived(&self) {
        let (state, changed) = &*self.inner;
        gate_state(state).requested = true;
        changed.notify_all();
    }

    /// Hold the responder's connection thread until released, by
    /// [`Self::release`] or by the test's last handle dropping. `false`
    /// means the backstop fired first: the caller closes the connection.
    fn wait_release(&self) -> bool {
        let (state, changed) = &*self.inner;
        let guard = gate_state(state);
        let (guard, _) = changed
            .wait_timeout_while(guard, self.backstop, |state| !state.released)
            .unwrap_or_else(PoisonError::into_inner);
        guard.released
    }
}

impl Route {
    /// A route that answers every hit with `response`.
    pub fn new(method: &str, path_prefix: &str, response: ScriptedResponse) -> Self {
        Self::sequence(method, path_prefix, vec![response])
    }

    /// A route that answers its hits in order, one response per hit, and
    /// repeats the last response once the list is exhausted.
    ///
    /// ```
    /// use ovstorage_plugin_test::{Route, ScriptedResponse};
    ///
    /// // The first GET sees a failed precondition; every later GET succeeds.
    /// let route = Route::sequence(
    ///     "GET",
    ///     "/bucket/key",
    ///     vec![
    ///         ScriptedResponse {
    ///             status: 412,
    ///             headers: vec![],
    ///             body: Vec::new(),
    ///         },
    ///         ScriptedResponse::ok(b"fresh"),
    ///     ],
    /// );
    /// assert_eq!(route.responses().len(), 2);
    /// ```
    ///
    /// # Panics
    ///
    /// Panics when `responses` is empty. A route with nothing to say is a
    /// scripting mistake, and failing at construction points straight at
    /// it instead of surfacing later as an unmatched `400`.
    pub fn sequence(method: &str, path_prefix: &str, responses: Vec<ScriptedResponse>) -> Self {
        assert!(
            !responses.is_empty(),
            "Route::sequence needs at least one response"
        );
        Self {
            method: method.to_uppercase(),
            path_prefix: path_prefix.to_string(),
            required_header: None,
            responses,
            cursor: AtomicUsize::new(0),
            gate: None,
            early: false,
            drain_gate: None,
        }
    }

    /// A route that answers every hit with `response`, but only once the
    /// test has called [`ResponseGate::release`]; the request is read and
    /// captured before the hold. The same gate may be shared by several
    /// routes, and a test holding the handle can wait for the request with
    /// [`ResponseGate::wait_requested`].
    pub fn held(
        method: &str,
        path_prefix: &str,
        response: ScriptedResponse,
        gate: &ResponseGate,
    ) -> Self {
        let mut route = Self::new(method, path_prefix, response);
        route.gate = Some(gate.for_route());
        route
    }

    /// A route that answers every hit with `response` after reading the
    /// request head, without waiting for the body. The request is captured
    /// with an empty body, and whatever body the client still sends is
    /// immediately drained until it hangs up, so the answer reaches the
    /// client intact instead of being discarded by a reset.
    ///
    /// Writing the answer before draining does not ensure the client
    /// observes it before the upload leaves in full, even for a large body.
    /// Use [`Self::answering_before_body_with_drain_gate`] when the test
    /// depends on the client observing an incomplete upload.
    pub fn answering_before_body(
        method: &str,
        path_prefix: &str,
        response: ScriptedResponse,
    ) -> Self {
        let mut route = Self::new(method, path_prefix, response);
        route.early = true;
        route
    }

    /// Answer from the request head, then hold the remaining body drain
    /// until `gate` is released. This keeps the responder from consuming
    /// the whole upload while the client is still processing the answer.
    /// Use a body larger than the sockets' buffering when the test needs
    /// upload bytes to remain unsent. Release the gate after the client
    /// observes its result; dropping its last test-side handle also releases
    /// it, including during unwinding. [`ResponseGate::wait_requested`]
    /// observes the written answer, not a drained request body.
    pub fn answering_before_body_with_drain_gate(
        method: &str,
        path_prefix: &str,
        response: ScriptedResponse,
        gate: &ResponseGate,
    ) -> Self {
        let mut route = Self::answering_before_body(method, path_prefix, response);
        route.drain_gate = Some(gate.for_route());
        route
    }

    /// The scripted answers in the order they are served; a [`Route::new`]
    /// route holds exactly one.
    pub fn responses(&self) -> &[ScriptedResponse] {
        &self.responses
    }

    /// Match requests carrying this header value.
    pub fn requiring_header(mut self, name: &str, value: &str) -> Self {
        self.required_header = Some((name.into(), value.into()));
        self
    }

    fn matches(&self, request: &CapturedRequest) -> bool {
        self.method.eq_ignore_ascii_case(&request.method)
            && request.path.starts_with(&self.path_prefix)
            && self
                .required_header
                .as_ref()
                .is_none_or(|(name, value)| request.header(name) == Some(value.as_str()))
    }

    /// Takes the answer for one hit and advances the cursor. The cursor
    /// saturates at the last answer, so a repeating route serves it
    /// forever and never indexes past the script.
    fn next_response(&self) -> ScriptedResponse {
        let last = self.responses.len() - 1;
        let served = match self
            .cursor
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |next| {
                (next < last).then_some(next + 1)
            }) {
            Ok(before) | Err(before) => before,
        };
        self.responses[served].clone()
    }
}

/// One captured request, retrieved via [`Responder::captures`].
#[derive(Clone, Debug)]
pub struct CapturedRequest {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl CapturedRequest {
    /// Header lookup, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

struct ResponderState {
    routes: Vec<Route>,
    captures: Vec<CapturedRequest>,
    // Surfaces unexpected requests as a captured 400, not a TCP drop.
    default_response: ScriptedResponse,
}

/// Loopback-only HTTP responder; stops on drop.
pub struct Responder {
    addr: SocketAddr,
    state: Arc<Mutex<ResponderState>>,
    shutdown: Arc<AtomicBool>,
    accept_thread: Mutex<Option<JoinHandle<()>>>,
}

impl Responder {
    /// Start on a loopback ephemeral port.
    pub fn start(routes: Vec<Route>) -> std::io::Result<Self> {
        let listener = PollingListener::bind_loopback()?;
        let addr = listener.local_addr()?;

        let state = Arc::new(Mutex::new(ResponderState {
            routes,
            captures: Vec::new(),
            default_response: ScriptedResponse {
                status: 400,
                headers: vec![],
                body: b"unmatched request".to_vec(),
            },
        }));
        let state_for_thread = state.clone();
        let shutdown = Arc::new(AtomicBool::new(false));
        let shutdown_for_thread = shutdown.clone();

        let handle = thread::Builder::new()
            .name("ovs-test-resp".into())
            .spawn(move || {
                let running = || !shutdown_for_thread.load(Ordering::Acquire);
                while running() {
                    match listener.accept_while(running) {
                        Ok(None) => break,
                        Ok(Some((s, _peer))) => {
                            let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                            let st = state_for_thread.clone();
                            thread::Builder::new()
                                .name("ovs-test-conn".into())
                                .spawn(move || handle_connection(s, st))
                                .expect("failed to spawn thread");
                        }
                        Err(error) => {
                            eprintln!("ovs-test-resp accept error: {error}");
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            })?;

        Ok(Self {
            addr,
            state,
            shutdown,
            accept_thread: Mutex::new(Some(handle)),
        })
    }

    /// Base URL for redirect emission. Always loopback.
    pub fn base_url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Snapshot the captured requests.
    pub fn captures(&self) -> Vec<CapturedRequest> {
        self.state
            .lock()
            .map(|s| s.captures.clone())
            .unwrap_or_default()
    }

    /// Replace the route table without restarting the listener.
    pub fn set_routes(&self, routes: Vec<Route>) {
        if let Ok(mut s) = self.state.lock() {
            s.routes = routes;
            s.captures.clear();
        }
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(self.addr);
        if let Ok(mut slot) = self.accept_thread.lock()
            && let Some(handle) = slot.take()
        {
            let _ = handle.join();
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<Mutex<ResponderState>>) {
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .expect("test-responder: cloning stream for read side"),
    );
    let (mut request, content_length) = match read_head(&mut reader) {
        Ok(head) => head,
        Err(_) => return,
    };
    // Whether the matching route answers from the head alone is decided
    // before the body is read; the cursor moves only once the request is
    // captured, below, so served order and capture order still agree.
    let early = {
        let st = state.lock().expect("test-responder state lock");
        st.routes
            .iter()
            .find(|route| route.matches(&request))
            .is_some_and(|route| route.early)
    };
    if !early && content_length > 0 {
        // Content-Length only; no chunked. Streaming-write tests should
        // capture a fixed-length request here.
        let mut body = vec![0u8; content_length];
        if reader.read_exact(&mut body).is_err() {
            return;
        }
        request.body = body;
    }

    let (response, gate, drain_gate) = {
        let mut st = state.lock().expect("test-responder state lock");
        // Advancing the cursor under the state lock keeps the served order
        // identical to the capture order, so a test can line the two up.
        let scripted = st
            .routes
            .iter()
            .find(|route| route.matches(&request))
            .map(|route| {
                (
                    route.next_response(),
                    route.gate.clone(),
                    route.drain_gate.clone(),
                )
            });
        st.captures.push(request);
        scripted.unwrap_or_else(|| (st.default_response.clone(), None, None))
    };
    // The hold sits outside the state lock: a held answer must not stop the
    // responder from capturing and serving every other request meanwhile. A
    // hold the test never ended is not answered late: the connection is
    // closed without a response, so the client fails visibly instead of
    // receiving, after the fact, the answer the test meant to control.
    if let Some(gate) = gate {
        gate.arrived();
        if !gate.wait_release() {
            eprintln!(
                "ovs-test-resp: ResponseGate backstop ({:?}) fired before the test released the \
                 held answer; withholding it and closing the connection",
                gate.backstop
            );
            return;
        }
    }

    let answered = write_response(&mut stream, &response).is_ok();
    if early {
        if let Some(gate) = drain_gate {
            if !answered {
                return;
            }
            gate.arrived();
            if !gate.wait_release() {
                eprintln!(
                    "ovs-test-resp: body-drain gate backstop ({:?}) fired before release",
                    gate.backstop
                );
                return;
            }
        }
        // The client was answered while it may still be sending the body:
        // drain what arrives until it hangs up, so the connection is never
        // closed with unread bytes, which would reset it and could discard
        // the answer before the client has read it.
        let mut sink = [0u8; 64 * 1024];
        while matches!(reader.read(&mut sink), Ok(n) if n > 0) {}
    }
}

/// The request line and headers, with the body left unread: the capture
/// without its body, and the `Content-Length` the body will have.
fn read_head<R: BufRead>(reader: &mut R) -> std::io::Result<(CapturedRequest, usize)> {
    let mut line = String::new();
    reader.read_line(&mut line)?;
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.len() < 2 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "malformed request line",
        ));
    }
    let method = parts[0].to_string();
    let path = parts[1].to_string();

    let mut headers: Vec<(String, String)> = Vec::new();
    let mut content_length: usize = 0;
    loop {
        line.clear();
        reader.read_line(&mut line)?;
        if line == "\r\n" || line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.trim_end().split_once(':') {
            let k = k.trim().to_lowercase();
            let v = v.trim().to_string();
            if k == "content-length" {
                content_length = v.parse().unwrap_or(0);
            }
            headers.push((k, v));
        }
    }

    Ok((
        CapturedRequest {
            method,
            path,
            headers,
            body: Vec::new(),
        },
        content_length,
    ))
}

/// Reason phrase for the status line. Codes outside the table still get
/// a well-formed line, so a test can script any status the client under
/// test has to classify by number alone.
fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        302 => "Found",
        307 => "Temporary Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        409 => "Conflict",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        416 => "Range Not Satisfiable",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Unknown",
    }
}

fn write_response<W: Write>(out: &mut W, response: &ScriptedResponse) -> std::io::Result<()> {
    write!(
        out,
        "HTTP/1.1 {} {}\r\n",
        response.status,
        reason_phrase(response.status)
    )?;
    let mut have_content_length = false;
    let mut header_map: HashMap<String, ()> = HashMap::new();
    for (k, v) in &response.headers {
        if k.eq_ignore_ascii_case("content-length") {
            have_content_length = true;
        }
        header_map.insert(k.to_lowercase(), ());
        write!(out, "{}: {}\r\n", k, v)?;
    }
    if !have_content_length {
        write!(out, "content-length: {}\r\n", response.body.len())?;
    }
    if !header_map.contains_key("connection") {
        // Force close so the client EOFs without waiting on keep-alive.
        write!(out, "connection: close\r\n")?;
    }
    write!(out, "\r\n")?;
    out.write_all(&response.body)?;
    out.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};

    fn split_url(url: &str) -> (&str, String) {
        let after = url.strip_prefix("http://").unwrap();
        after
            .split_once('/')
            .map(|(h, p)| (h, format!("/{p}")))
            .unwrap_or((after, "/".into()))
    }

    fn http_get_raw(url: &str) -> Vec<u8> {
        let (host, path) = split_url(url);
        let mut stream = TcpStream::connect(host).unwrap();
        write!(
            stream,
            "GET {} HTTP/1.1\r\nhost: {}\r\nconnection: close\r\n\r\n",
            path, host
        )
        .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        raw
    }

    fn http_get(url: &str) -> (u16, Vec<(String, String)>, Vec<u8>) {
        parse_response(&http_get_raw(url))
    }

    fn http_put(url: &str, body: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let (host, path) = split_url(url);
        let mut stream = TcpStream::connect(host).unwrap();
        write!(
            stream,
            "PUT {} HTTP/1.1\r\nhost: {}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
            path,
            host,
            body.len()
        )
        .unwrap();
        stream.write_all(body).unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        parse_response(&raw)
    }

    fn parse_response(raw: &[u8]) -> (u16, Vec<(String, String)>, Vec<u8>) {
        let s = String::from_utf8_lossy(raw);
        let mut iter = s.splitn(2, "\r\n\r\n");
        let head = iter.next().unwrap();
        let body_str = iter.next().unwrap_or("");
        let mut lines = head.lines();
        let status_line = lines.next().unwrap();
        let parts: Vec<&str> = status_line.split_whitespace().collect();
        let status: u16 = parts[1].parse().unwrap();
        let mut headers = Vec::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_lowercase(), v.trim().to_string()));
            }
        }
        let content_length: usize = headers
            .iter()
            .find(|(k, _)| k == "content-length")
            .and_then(|(_, v)| v.parse().ok())
            .unwrap_or(body_str.len());
        let body = body_str.as_bytes()[..content_length.min(body_str.len())].to_vec();
        (status, headers, body)
    }

    fn status_only(status: u16) -> ScriptedResponse {
        ScriptedResponse {
            status,
            headers: vec![],
            body: Vec::new(),
        }
    }

    #[test]
    fn responder_serves_scripted_get_and_records_capture() {
        let routes = vec![Route::new("GET", "/hello", ScriptedResponse::ok(b"world"))];
        let resp = Responder::start(routes).expect("responder starts");
        let url = format!("{}hello", resp.base_url());
        let (status, _headers, body) = http_get(&url);
        assert_eq!(status, 200);
        assert_eq!(body, b"world");
        let captures = resp.captures();
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].method, "GET");
        assert!(captures[0].path.starts_with("/hello"));
    }

    /// An early route answers from the head alone: the client reads the
    /// answer while almost all of the body it announced is still unsent,
    /// and the capture records the request with an empty body.
    #[test]
    fn an_early_route_answers_before_the_body_has_been_sent() {
        let routes = vec![Route::answering_before_body(
            "PUT",
            "/early",
            status_only(403),
        )];
        let resp = Responder::start(routes).expect("responder starts");
        let url = format!("{}early", resp.base_url());
        let (host, path) = split_url(&url);
        let mut stream = TcpStream::connect(host).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        write!(
            stream,
            "PUT {path} HTTP/1.1\r\nhost: {host}\r\ncontent-length: 1000000\r\nconnection: close\r\n\r\n"
        )
        .unwrap();
        stream.write_all(&[7u8; 16]).unwrap();
        // The answer's head arrives although 999_984 bytes are still owed.
        let mut raw = Vec::new();
        let mut byte = [0u8; 1];
        while !raw.ends_with(b"\r\n\r\n") {
            stream
                .read_exact(&mut byte)
                .expect("the early answer arrives");
            raw.push(byte[0]);
        }
        let (status, _headers, _body) = parse_response(&raw);
        assert_eq!(status, 403);
        drop(stream);
        let captures = resp.captures();
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].method, "PUT");
        assert!(captures[0].body.is_empty(), "the body was never read");
        assert_eq!(captures[0].header("content-length"), Some("1000000"));
    }

    #[test]
    fn an_early_answer_holds_unread_body_until_release_or_last_owner_drop() {
        for release_by_drop in [false, true] {
            let gate = ResponseGate::new();
            let route = Route::answering_before_body_with_drain_gate(
                "PUT",
                "/early",
                status_only(200),
                &gate,
            );
            let state = Arc::new(Mutex::new(ResponderState {
                routes: vec![route.clone()],
                captures: Vec::new(),
                default_response: status_only(404),
            }));
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (server, _) = listener.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut observer = server.try_clone().unwrap();
            let (done, finished) = std::sync::mpsc::channel();
            let served_state = Arc::clone(&state);
            let worker = thread::spawn(move || {
                handle_connection(server, served_state);
                done.send(()).unwrap();
            });
            client
                .write_all(b"PUT /early HTTP/1.1\r\nhost: localhost\r\ncontent-length: 7\r\n\r\n")
                .unwrap();
            gate.wait_requested();
            let mut answer = Vec::new();
            let mut byte = [0u8; 1];
            while !answer.ends_with(b"\r\n\r\n") {
                client.read_exact(&mut byte).unwrap();
                answer.push(byte[0]);
            }
            assert_eq!(parse_response(&answer).0, 200);

            // Send only after the head has been read, so these bytes cannot
            // be hidden in the connection's BufReader. Peeking does not
            // consume them: the drain must leave them for the release.
            client.write_all(b"payload").unwrap();
            client.shutdown(std::net::Shutdown::Write).unwrap();
            // The gate is reached and the body plus EOF are available:
            // the responder must stay held until the test releases it.
            assert_eq!(
                finished.recv_timeout(Duration::from_millis(200)),
                Err(std::sync::mpsc::RecvTimeoutError::Timeout),
                "drained before release"
            );
            assert_eq!(observer.peek(&mut byte).unwrap(), 1);
            assert_eq!(byte, [b'p']);
            if !release_by_drop {
                gate.release();
            }
            drop(gate);
            finished.recv_timeout(Duration::from_secs(10)).unwrap();
            worker.join().unwrap();
            assert_eq!(
                observer.read(&mut byte).unwrap(),
                0,
                "body drained before EOF"
            );
            assert!(state.lock().unwrap().captures[0].body.is_empty());
        }
    }

    #[test]
    fn an_ungated_early_answer_can_drain_before_the_client_reads_it() {
        let state = Arc::new(Mutex::new(ResponderState {
            routes: vec![Route::answering_before_body(
                "PUT",
                "/early",
                status_only(200),
            )],
            captures: Vec::new(),
            default_response: status_only(404),
        }));
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        let worker = thread::spawn(move || {
            handle_connection(server, state);
            done.send(()).unwrap();
        });
        client
            .write_all(
                b"PUT /early HTTP/1.1\r\nhost: localhost\r\ncontent-length: 7\r\n\r\npayload",
            )
            .unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        // The connection has drained and closed before this client reads
        // the early answer: sending it first does not order its observation.
        finished.recv_timeout(Duration::from_secs(10)).unwrap();
        worker.join().unwrap();
        let mut answer = Vec::new();
        client.read_to_end(&mut answer).unwrap();
        assert_eq!(parse_response(&answer).0, 200);
    }

    #[test]
    fn responder_records_put_body_for_assertion() {
        let routes = vec![Route::new(
            "PUT",
            "/upload",
            ScriptedResponse {
                status: 201,
                headers: vec![("etag".into(), "v1".into())],
                body: Vec::new(),
            },
        )];
        let resp = Responder::start(routes).expect("responder starts");
        let url = format!("{}upload", resp.base_url());
        let (status, headers, _body) = http_put(&url, b"payload-bytes");
        assert_eq!(status, 201);
        assert!(headers.iter().any(|(k, v)| k == "etag" && v == "v1"));
        let captures = resp.captures();
        assert_eq!(captures.len(), 1);
        assert_eq!(captures[0].method, "PUT");
        assert_eq!(captures[0].body, b"payload-bytes");
        assert_eq!(captures[0].header("content-length"), Some("13"));
    }

    #[test]
    fn responder_returns_400_for_unmatched_route() {
        let resp = Responder::start(vec![]).expect("responder starts");
        let url = format!("{}some/path", resp.base_url());
        let (status, _headers, _body) = http_get(&url);
        assert_eq!(status, 400);
        let captures = resp.captures();
        assert_eq!(captures.len(), 1);
    }

    #[test]
    fn responder_base_url_is_loopback_only() {
        let resp = Responder::start(vec![]).expect("responder starts");
        let addr = resp.addr();
        assert!(addr.ip().is_loopback());
    }

    #[test]
    fn write_response_emits_each_reason_phrase_verbatim() {
        let cases: &[(u16, &str)] = &[
            (200, "OK"),
            (201, "Created"),
            (204, "No Content"),
            (206, "Partial Content"),
            (302, "Found"),
            (307, "Temporary Redirect"),
            (400, "Bad Request"),
            (401, "Unauthorized"),
            (403, "Forbidden"),
            (404, "Not Found"),
            (409, "Conflict"),
            (412, "Precondition Failed"),
            (413, "Payload Too Large"),
            (416, "Range Not Satisfiable"),
            (422, "Unprocessable Entity"),
            (429, "Too Many Requests"),
            (500, "Internal Server Error"),
            (503, "Service Unavailable"),
            // Codes outside the table still produce a well-formed line.
            (299, "Unknown"),
            (599, "Unknown"),
        ];
        for &(status, phrase) in cases {
            let mut out = Vec::new();
            write_response(&mut out, &status_only(status)).expect("write succeeds");
            let text = String::from_utf8(out).expect("response is ascii");
            let status_line = text.split("\r\n").next().unwrap();
            assert_eq!(status_line, format!("HTTP/1.1 {status} {phrase}"));
        }
    }

    #[test]
    fn responder_puts_reason_phrase_on_the_wire() {
        let routes = vec![Route::new("GET", "/stale", status_only(412))];
        let resp = Responder::start(routes).expect("responder starts");
        let raw = http_get_raw(&format!("{}stale", resp.base_url()));
        assert!(
            raw.starts_with(b"HTTP/1.1 412 Precondition Failed\r\n"),
            "unexpected head: {}",
            String::from_utf8_lossy(&raw)
        );
    }

    /// A hold the test never ends is not answered late: when the backstop
    /// fires the client gets no response at all, so an ordering assertion
    /// cannot pass by accident.
    #[test]
    fn a_backstopped_hold_withholds_the_answer_instead_of_writing_it_late() {
        let gate = ResponseGate::new().with_backstop(Duration::from_millis(200));
        let resp = Responder::start(vec![Route::held(
            "GET",
            "/held",
            ScriptedResponse::ok(b"late"),
            &gate,
        )])
        .unwrap();
        let held_url = format!("{}held", resp.base_url());
        let client = std::thread::spawn(move || http_get_raw(&held_url));
        gate.wait_requested();
        let raw = client.join().unwrap();
        assert!(
            raw.is_empty(),
            "the backstop closes the connection without an answer: {}",
            String::from_utf8_lossy(&raw)
        );
        drop(gate);
    }

    /// Dropping the test's last handle releases the hold, so a test that
    /// panics or returns without releasing never leaves a thread waiting.
    #[test]
    fn dropping_the_gate_releases_the_held_answer() {
        let gate = ResponseGate::new();
        let resp = Responder::start(vec![Route::held(
            "GET",
            "/held",
            ScriptedResponse::ok(b"late"),
            &gate,
        )])
        .unwrap();
        let held_url = format!("{}held", resp.base_url());
        let client = std::thread::spawn(move || http_get_raw(&held_url));
        gate.wait_requested();
        drop(gate);
        let raw = client.join().unwrap();
        assert!(String::from_utf8_lossy(&raw).ends_with("late"));
    }

    /// A held route captures its request before the hold and answers only
    /// on release; the other routes keep serving meanwhile.
    #[test]
    fn a_held_route_answers_only_when_released() {
        let gate = ResponseGate::new();
        let resp = Responder::start(vec![
            Route::held("GET", "/held", ScriptedResponse::ok(b"late"), &gate),
            Route::new("GET", "/free", ScriptedResponse::ok(b"now")),
        ])
        .unwrap();
        let held_url = format!("{}held", resp.base_url());
        let client = std::thread::spawn(move || http_get_raw(&held_url));
        gate.wait_requested();
        assert_eq!(
            resp.captures().len(),
            1,
            "the held request is captured before the hold"
        );
        assert!(!client.is_finished(), "the client still waits");
        let (status, _, body) = http_get(&format!("{}free", resp.base_url()));
        assert_eq!((status, body.as_slice()), (200, &b"now"[..]));
        gate.release();
        let raw = client.join().unwrap();
        assert!(
            String::from_utf8_lossy(&raw).ends_with("late"),
            "the held answer arrives after release: {}",
            String::from_utf8_lossy(&raw)
        );
    }

    #[test]
    fn plain_route_repeats_its_single_answer() {
        let route = Route::new("GET", "/same", ScriptedResponse::ok(b"always"));
        assert_eq!(route.responses().len(), 1);
        let resp = Responder::start(vec![route]).expect("responder starts");
        let url = format!("{}same", resp.base_url());
        for _ in 0..3 {
            let (status, _headers, body) = http_get(&url);
            assert_eq!(status, 200);
            assert_eq!(body, b"always");
        }
        assert_eq!(resp.captures().len(), 3);
    }

    #[test]
    fn sequenced_route_answers_in_order_then_repeats_last() {
        let routes = vec![Route::sequence(
            "GET",
            "/obj",
            vec![
                ScriptedResponse {
                    status: 412,
                    headers: vec![],
                    body: b"stale".to_vec(),
                },
                ScriptedResponse::ok(b"fresh"),
            ],
        )];
        let resp = Responder::start(routes).expect("responder starts");
        let url = format!("{}obj", resp.base_url());

        let (status, _headers, body) = http_get(&url);
        assert_eq!((status, body.as_slice()), (412, &b"stale"[..]));
        let (status, _headers, body) = http_get(&url);
        assert_eq!((status, body.as_slice()), (200, &b"fresh"[..]));
        // The script is exhausted; the last answer keeps repeating.
        for _ in 0..2 {
            let (status, _headers, body) = http_get(&url);
            assert_eq!((status, body.as_slice()), (200, &b"fresh"[..]));
        }
        assert_eq!(resp.captures().len(), 4);
    }

    #[test]
    fn sequenced_routes_keep_separate_cursors_and_first_match_order() {
        let routes = vec![
            Route::sequence(
                "GET",
                "/a",
                vec![ScriptedResponse::ok(b"a1"), ScriptedResponse::ok(b"a2")],
            ),
            Route::sequence(
                "GET",
                "/b",
                vec![ScriptedResponse::ok(b"b1"), ScriptedResponse::ok(b"b2")],
            ),
            // Shadowed by the "/a" sequence above: first match still wins.
            Route::new("GET", "/a", ScriptedResponse::ok(b"shadowed")),
            Route::new("GET", "", ScriptedResponse::ok(b"catch-all")),
        ];
        let resp = Responder::start(routes).expect("responder starts");
        let base = resp.base_url();
        let body_of = |path: &str| http_get(&format!("{base}{path}")).2;

        assert_eq!(body_of("b"), b"b1");
        assert_eq!(body_of("a"), b"a1");
        assert_eq!(body_of("a"), b"a2");
        assert_eq!(body_of("c"), b"catch-all");
        assert_eq!(body_of("b"), b"b2");
        assert_eq!(body_of("a"), b"a2");
    }

    #[test]
    fn sequenced_route_hands_each_answer_to_exactly_one_concurrent_hit() {
        const HITS: u8 = 8;
        let script: Vec<ScriptedResponse> = (0..HITS)
            .map(|i| ScriptedResponse::ok(&[b'0' + i]))
            .collect();
        let resp = Responder::start(vec![Route::sequence("GET", "/race", script)])
            .expect("responder starts");
        let url = format!("{}race", resp.base_url());

        let mut bodies: Vec<Vec<u8>> = thread::scope(|scope| {
            // Spawn every worker before joining any, so the hits overlap
            // instead of running one after another.
            let mut workers = Vec::with_capacity(usize::from(HITS));
            for _ in 0..HITS {
                workers.push(scope.spawn(|| http_get(&url).2));
            }
            workers
                .into_iter()
                .map(|worker| worker.join().expect("worker finishes"))
                .collect()
        });
        bodies.sort();
        let expected: Vec<Vec<u8>> = (0..HITS).map(|i| vec![b'0' + i]).collect();
        assert_eq!(bodies, expected);
    }

    #[test]
    fn cloned_sequenced_route_advances_on_its_own() {
        let template = Route::sequence(
            "GET",
            "/t",
            vec![
                ScriptedResponse::ok(b"first"),
                ScriptedResponse::ok(b"second"),
            ],
        );
        let first = Responder::start(vec![template.clone()]).expect("responder starts");
        let second = Responder::start(vec![template]).expect("responder starts");
        assert_eq!(http_get(&format!("{}t", first.base_url())).2, b"first");
        assert_eq!(http_get(&format!("{}t", first.base_url())).2, b"second");
        assert_eq!(http_get(&format!("{}t", second.base_url())).2, b"first");
    }

    #[test]
    #[should_panic(expected = "at least one response")]
    fn sequence_rejects_an_empty_script() {
        let _ = Route::sequence("GET", "/", vec![]);
    }
}
