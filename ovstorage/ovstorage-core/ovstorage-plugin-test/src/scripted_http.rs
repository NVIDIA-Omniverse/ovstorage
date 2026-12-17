// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Scripted single-response HTTP mock server for provider tests.
//!
//! Answers every request with ONE canned response, counts hits, and
//! records raw requests for wire-level assertions. Binds only
//! `127.0.0.1`. This is the shared "dumbest possible cloud endpoint"
//! used by the cloud provider crates' conformance and
//! connection-lifecycle suites — hoisted here so the six per-crate
//! copies cannot drift independently. For route-based scripting with
//! structured captures use [`crate::Responder`] instead.
//!
//! Request framing is Content-Length aware: the reader waits for the
//! full body (no chunked encoding), so captured requests include
//! uploaded bytes and the canned response never races a mid-body
//! client. Manual framing avoids dragging an HTTP server crate into
//! the test plugin.

use std::io::{ErrorKind, Read, Write};
use std::net::{Ipv4Addr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::HANG_GUARD;

/// One canned HTTP response replayed for every request the server
/// receives. `Connection: close` and `Content-Length` are always
/// emitted; extra headers (e.g. azure's `x-ms-error-code`) slot in
/// between.
#[derive(Clone, Debug)]
pub struct CannedHttpResponse {
    status_line: String,
    content_type: String,
    headers: Vec<(String, String)>,
    body: String,
    truncate_body_after: Option<usize>,
}

impl CannedHttpResponse {
    /// Canned response with the given status line (e.g. `"200 OK"`,
    /// `"409 Conflict"`) and body, typed `application/octet-stream`.
    pub fn new(status_line: impl Into<String>, body: impl Into<String>) -> Self {
        Self {
            status_line: status_line.into(),
            content_type: "application/octet-stream".into(),
            headers: Vec::new(),
            body: body.into(),
            truncate_body_after: None,
        }
    }

    /// Serve an ASCII fixture object, honoring a single HTTP byte range.
    pub fn object(raw: &str, body: &str) -> Self {
        let Some(range) = raw
            .lines()
            .skip(1)
            .take_while(|line| !line.is_empty())
            .filter_map(|line| line.split_once(':'))
            .find_map(|(k, v)| k.eq_ignore_ascii_case("range").then(|| v.trim()))
        else {
            return Self::new("200 OK", body);
        };
        let len = body.len() as u64;
        if let Some((start, end)) = crate::range_origin::parse_range(range) {
            let end = end.unwrap_or(u64::MAX).min(len.saturating_sub(1));
            if start < len && start <= end {
                return Self::new("206 Partial Content", &body[start as usize..=end as usize])
                    .with_header("Content-Range", format!("bytes {start}-{end}/{len}"));
            }
        }
        Self::new("416 Range Not Satisfiable", "")
            .with_header("Content-Range", format!("bytes */{len}"))
    }

    /// [`CannedHttpResponse::new`] typed `application/xml` (azure /
    /// s3 wire format).
    pub fn xml(status_line: impl Into<String>, body: impl Into<String>) -> Self {
        Self::new(status_line, body).with_content_type("application/xml")
    }

    /// [`CannedHttpResponse::new`] typed `application/json` (gcs wire
    /// format).
    pub fn json(status_line: impl Into<String>, body: impl Into<String>) -> Self {
        Self::new(status_line, body).with_content_type("application/json")
    }

    /// Override the `Content-Type` header value.
    pub fn with_content_type(mut self, content_type: impl Into<String>) -> Self {
        self.content_type = content_type.into();
        self
    }

    /// Append an extra response header (e.g. `x-ms-error-code`).
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Close the response after sending at most `bytes` body bytes while
    /// retaining the full body's `Content-Length` header.
    pub fn truncate_body_after(mut self, bytes: usize) -> Self {
        self.truncate_body_after = Some(bytes);
        self
    }

    pub(crate) fn render(&self) -> Vec<u8> {
        let mut extra = String::new();
        for (name, value) in &self.headers {
            extra.push_str(&format!("{name}: {value}\r\n"));
        }
        let head = format!(
            "HTTP/1.1 {}\r\nConnection: close\r\n{extra}Content-Type: {}\r\nContent-Length: {}\r\n\r\n",
            self.status_line,
            self.content_type,
            self.body.len(),
        );
        let body = self.body.as_bytes();
        let sent_len = self
            .truncate_body_after
            .unwrap_or(body.len())
            .min(body.len());
        let mut rendered = head.into_bytes();
        rendered.extend_from_slice(&body[..sent_len]);
        rendered
    }
}

/// Handle to a spawned scripted server: the loopback endpoint, a hit
/// counter, and the raw-request log.
///
/// The accept loop runs for the life of the test process (the six
/// hoisted copies all leaked their accept thread the same way; test
/// binaries are short-lived).
pub struct ScriptedHttpServer {
    endpoint: String,
    hits: Arc<AtomicUsize>,
    requests: Arc<Mutex<Vec<String>>>,
}

impl ScriptedHttpServer {
    /// Bind a loopback ephemeral port and answer every request with
    /// `response`.
    pub fn spawn(response: CannedHttpResponse) -> Self {
        Self::spawn_handler(move |_| response.clone())
    }

    /// Answer each request from fixture state rather than assuming an RPC order.
    pub fn spawn_handler(
        mut handler: impl FnMut(&str) -> CannedHttpResponse + Send + 'static,
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral");
        let endpoint = format!("http://{}", listener.local_addr().expect("local addr"));
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let hits_for_thread = hits.clone();
        let requests_for_thread = requests.clone();
        thread::Builder::new()
            .name("ovs-test-scripted-http".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let Some(raw) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let rendered = handler(&raw).render();
                    hits_for_thread.fetch_add(1, Ordering::SeqCst);
                    requests_for_thread
                        .lock()
                        .expect("requests poisoned")
                        .push(raw);
                    let _ = stream.write_all(&rendered);
                    let _ = stream.flush();
                }
            })
            .expect("spawn scripted server");
        Self {
            endpoint,
            hits,
            requests,
        }
    }

    /// Bind a loopback ephemeral port and answer each request with the next
    /// entry of `script`, in order.
    ///
    /// A `None` entry answers by **closing the connection without a
    /// response**, which surfaces to the client as a transport error rather
    /// than a status. That is the only way to exercise a code path whose
    /// failure mode is "the request never completed" — a rollback whose token
    /// refresh or socket dies, say — as distinct from one that returns a
    /// non-2xx.
    ///
    /// Requests beyond the end of `script` are answered with its last entry,
    /// so a script need only cover the prefix under test.
    pub fn spawn_sequence(script: Vec<Option<CannedHttpResponse>>) -> Self {
        Self::spawn_sequence_for(|_| script)
    }

    /// [`Self::spawn_sequence`], with the script written once the endpoint
    /// is known: `script` is given `http://127.0.0.1:<port>`. For a script
    /// that has to name its own server, such as a redirect to the same host
    /// and port on another scheme.
    pub fn spawn_sequence_for(
        script: impl FnOnce(&str) -> Vec<Option<CannedHttpResponse>>,
    ) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind ephemeral");
        let endpoint = format!("http://{}", listener.local_addr().expect("local addr"));
        let script = script(&endpoint);
        assert!(!script.is_empty(), "a script needs at least one entry");
        let hits = Arc::new(AtomicUsize::new(0));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let rendered: Vec<Option<Vec<u8>>> = script
            .into_iter()
            .map(|entry| entry.map(|response| response.render()))
            .collect();
        let hits_for_thread = hits.clone();
        let requests_for_thread = requests.clone();
        thread::Builder::new()
            .name("ovs-test-scripted-http-seq".into())
            .spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let Some(raw) = read_http_request(&mut stream) else {
                        continue;
                    };
                    let index = hits_for_thread.fetch_add(1, Ordering::SeqCst);
                    requests_for_thread
                        .lock()
                        .expect("requests poisoned")
                        .push(raw);
                    let entry = rendered
                        .get(index)
                        .unwrap_or_else(|| rendered.last().expect("non-empty script"));
                    match entry {
                        Some(response) => {
                            let _ = stream.write_all(response);
                            let _ = stream.flush();
                        }
                        // Drop the stream unanswered.
                        None => drop(stream),
                    }
                }
            })
            .expect("spawn scripted server");
        Self {
            endpoint,
            hits,
            requests,
        }
    }

    /// `http://127.0.0.1:<port>` base URL for the connection config.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    /// Number of requests answered so far.
    pub fn hits(&self) -> usize {
        self.hits.load(Ordering::SeqCst)
    }

    /// Snapshot of the raw requests received so far, in order.
    pub fn requests(&self) -> Vec<String> {
        self.requests.lock().expect("requests poisoned").clone()
    }
}

/// Whether a raw captured request carries the header `name: value`
/// (header name matched case-insensitively, value after trimming).
pub fn request_has_header(raw: &str, name: &str, value: &str) -> bool {
    let head = raw.split("\r\n\r\n").next().unwrap_or(raw);
    head.lines().skip(1).any(|line| {
        line.split_once(':')
            .is_some_and(|(k, v)| k.trim().eq_ignore_ascii_case(name) && v.trim() == value)
    })
}

/// The request-target from a raw HTTP request line.
pub fn request_target(raw: &str) -> Option<&str> {
    raw.lines().next()?.split_whitespace().nth(1)
}

/// Header names from a raw HTTP request, preserving their wire spelling.
pub fn request_header_names(raw: &str) -> Vec<String> {
    let head = raw.split("\r\n\r\n").next().unwrap_or(raw);
    head.lines()
        .skip(1)
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.trim().to_owned()))
        .collect()
}

// Content-Length-aware request read: waits for the header block, then
// for the declared body (no chunked encoding). The read timeout is the
// hang guard, which bounds how long a client that connects and never
// sends can hold the accept loop. It is no shorter because a request that
// misses it is dropped unanswered and uncounted, and a lenient caller (a
// verify that passes on a transport error) reports that as success: a
// slow, correct client must always be heard.
pub(crate) fn read_http_request(stream: &mut TcpStream) -> Option<String> {
    stream
        .set_read_timeout(Some(HANG_GUARD))
        .expect("set read timeout");
    read_http_request_from(stream)
}

pub(crate) fn read_http_request_from(stream: &mut impl Read) -> Option<String> {
    let mut request = Vec::new();
    let mut buf = [0u8; 8192];
    let mut header_end = None;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => break,
            Ok(len) => {
                request.extend_from_slice(&buf[..len]);
                if header_end.is_none() {
                    header_end = request
                        .windows(4)
                        .position(|window| window == b"\r\n\r\n")
                        .map(|pos| pos + 4);
                }
                if let Some(end) = header_end {
                    let headers = String::from_utf8_lossy(&request[..end]).to_lowercase();
                    let content_length = headers
                        .lines()
                        .find_map(|line| line.strip_prefix("content-length: "))
                        .and_then(|value| value.trim().parse::<usize>().ok())
                        .unwrap_or(0);
                    if request.len() >= end + content_length {
                        break;
                    }
                }
            }
            Err(err) if matches!(err.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => break,
            Err(_) => return None,
        }
    }
    (!request.is_empty()).then(|| String::from_utf8_lossy(&request).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn get(endpoint: &str, path: &str, extra_headers: &str) -> String {
        let host = endpoint.strip_prefix("http://").unwrap();
        let mut stream = TcpStream::connect(host).unwrap();
        write!(
            stream,
            "GET {path} HTTP/1.1\r\nhost: {host}\r\n{extra_headers}connection: close\r\n\r\n"
        )
        .unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        String::from_utf8_lossy(&raw).to_string()
    }

    #[test]
    fn serves_the_canned_response_with_extra_headers() {
        let server = ScriptedHttpServer::spawn(
            CannedHttpResponse::xml("409 Conflict", "<Error/>")
                .with_header("x-ms-error-code", "BlobAlreadyExists"),
        );
        let response = get(server.endpoint(), "/a", "");
        assert!(
            response.starts_with("HTTP/1.1 409 Conflict\r\n"),
            "{response}"
        );
        assert!(response.contains("x-ms-error-code: BlobAlreadyExists\r\n"));
        assert!(response.contains("Content-Type: application/xml\r\n"));
        assert!(response.ends_with("<Error/>"));
        assert_eq!(server.hits(), 1);
    }

    #[test]
    fn object_serves_the_requested_interval_or_416() {
        let server =
            ScriptedHttpServer::spawn_handler(|raw| CannedHttpResponse::object(raw, "abcde"));
        for (range, status, content_range, body) in [
            ("1-2", "206", "1-2/5", "bc"),
            ("3-9", "206", "3-4/5", "de"),
            ("5-", "416", "*/5", ""),
        ] {
            let response = get(server.endpoint(), "/", &format!("Range: bytes={range}\r\n"));
            let (headers, payload) = response.split_once("\r\n\r\n").unwrap();
            assert!(headers.starts_with(&format!("HTTP/1.1 {status} ")));
            assert!(headers.contains(&format!("Content-Range: bytes {content_range}\r\n")));
            assert_eq!(payload, body);
        }
    }

    #[test]
    fn counts_hits_and_records_raw_requests_in_order() {
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", "{}"));
        get(server.endpoint(), "/first?delimiter=%2F", "");
        get(server.endpoint(), "/second", "x-probe: yes\r\n");
        assert_eq!(server.hits(), 2);
        let requests = server.requests();
        assert_eq!(requests.len(), 2);
        assert!(requests[0].contains("delimiter="));
        assert!(request_has_header(&requests[1], "X-Probe", "yes"));
        assert!(!request_has_header(&requests[0], "X-Probe", "yes"));
    }

    #[test]
    fn waits_for_the_content_length_body() {
        let server = ScriptedHttpServer::spawn(CannedHttpResponse::new("200 OK", ""));
        let host = server
            .endpoint()
            .strip_prefix("http://")
            .unwrap()
            .to_string();
        let mut stream = TcpStream::connect(&host).unwrap();
        write!(
            stream,
            "PUT /obj HTTP/1.1\r\nhost: {host}\r\ncontent-length: 5\r\n\r\n"
        )
        .unwrap();
        stream.flush().unwrap();
        // Body arrives in a second write; the capture must include it.
        std::thread::sleep(Duration::from_millis(50));
        stream.write_all(b"hello").unwrap();
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).unwrap();
        let requests = server.requests();
        assert_eq!(requests.len(), 1);
        assert!(requests[0].ends_with("hello"), "{}", requests[0]);
    }
}
