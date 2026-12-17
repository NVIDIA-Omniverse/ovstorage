// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Loopback HTTP origin for exercising ranged downloads against one shared object.

use std::borrow::Cow;
use std::fmt::Write as _;
use std::io;
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::{JoinHandle, JoinSet};

/// Object, response headers, and per-connection behaviour of a [`RangeOrigin`].
#[derive(Debug, Clone)]
pub struct RangeOriginConfig {
    pub object: Arc<Vec<u8>>,
    /// Header name, value and object served when the request matches that value.
    /// The origin declares the selector in Vary on both representations.
    pub varied_object: Option<(String, String, Arc<Vec<u8>>)>,
    /// Bare entity tag, quoted on the wire. A preformatted tag is also accepted.
    pub etag: Option<String>,
    pub extra_headers: Vec<(String, String)>,
    /// Values for the Last-Modified and Date response headers, respectively.
    pub last_modified: Option<(String, String)>,
    pub honour_ranges: bool,
    /// Hold an un-ranged object response open after sending this many bytes.
    pub stall_full_body_after: Option<usize>,
    /// Each connection can write this many body bytes per tick. Zero disables pacing.
    pub bytes_per_tick: usize,
    pub tick: Duration,
    pub faults: Vec<RangeFault>,
    /// Targets lacking the query marker receive the supplied JSON metadata body.
    pub metadata_route: Option<(String, String)>,
    /// Answer object requests as the GCS JSON API's media endpoint does.
    pub gcs_media: Option<GcsMedia>,
}

/// Media responses of the GCS JSON API, as observed live: a bare ETag that
/// changes with the metageneration as well as the generation, and
/// `x-goog-generation` / `x-goog-metageneration` headers. `If-Match` is compared
/// with the bare tag verbatim, so a quoted tag fails with HTTP 412. A
/// `generation=` selector for another generation is HTTP 404 (an unversioned
/// bucket keeps only the live one) and `ifGenerationMatch=` for another
/// generation is HTTP 412. [`RangeFault::UpdateMetadataOnPart`] and
/// [`RangeFault::ReplaceObjectOnPart`] change the object from that part on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GcsMedia {
    pub generation: u64,
}

impl Default for RangeOriginConfig {
    fn default() -> Self {
        Self {
            object: Arc::default(),
            varied_object: None,
            etag: None,
            extra_headers: Vec::new(),
            last_modified: None,
            honour_ranges: true,
            stall_full_body_after: None,
            bytes_per_tick: 0,
            tick: Duration::ZERO,
            faults: Vec::new(),
            metadata_route: None,
            gcs_media: None,
        }
    }
}

/// Each fault targets the one-based ordinal of a request carrying a Range header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RangeFault {
    ServeFullBodyOnPart(usize),
    ChangeEtagOnPart(usize),
    CorruptPart(usize),
    TruncatePart(usize),
    TruncateAfterFirstByte(usize),
    /// End a chunked 206 cleanly after half of its declared byte range.
    ShortChunkedPart(usize),
    StallPart(usize),
    /// Read the request and send nothing, holding the connection open until
    /// the client abandons it.
    WithholdHeadersOnPart(usize),
    Redirect307OnPart(usize),
    Reject400OnPart(usize),
    Forbid403OnPart(usize),
    /// Send a 403 diagnostic as long as the requested part, then hold its
    /// advertised final byte open until the client disconnects.
    Stall403BodyOnPart(usize),
    Gone410OnPart(usize),
    Reject416OnPart(usize),
    /// Reply with 429 and a one-second Retry-After delay.
    Throttle429OnPart(usize),
    Unavailable503OnPart(usize),
    ChangeTotalOnPart(usize),
    ShiftRangeOnPart(usize),
    /// With [`GcsMedia`], bump the metageneration from this part on.
    UpdateMetadataOnPart(usize),
    /// With [`GcsMedia`], replace the object with a new generation from this part on.
    ReplaceObjectOnPart(usize),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapturedRange {
    pub target: String,
    /// The requested start and optional inclusive end, before clipping to the object.
    pub range: Option<(u64, Option<u64>)>,
    /// Lowercase field names and trimmed field values in wire order.
    pub headers: Vec<(String, String)>,
}

impl CapturedRange {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    async fn read(stream: &mut TcpStream) -> io::Result<Self> {
        let mut lines = BufReader::new(stream).lines();
        let mut request = Self {
            target: lines
                .next_line()
                .await?
                .as_deref()
                .and_then(|line| line.split_whitespace().nth(1))
                .ok_or(io::ErrorKind::InvalidData)?
                .to_owned(),
            range: None,
            headers: Vec::new(),
        };
        loop {
            let line = lines
                .next_line()
                .await?
                .ok_or(io::ErrorKind::UnexpectedEof)?;
            if line.is_empty() {
                break;
            }
            let (key, value) = line.split_once(':').ok_or(io::ErrorKind::InvalidData)?;
            request
                .headers
                .push((key.to_ascii_lowercase(), value.trim().to_owned()));
        }
        request.range = request.header("range").and_then(parse_range);
        Ok(request)
    }
}

pub(crate) fn parse_range(value: &str) -> Option<(u64, Option<u64>)> {
    let (unit, spec) = value.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (start, end) = spec.split_once('-')?;
    let end = if end.is_empty() {
        None
    } else {
        Some(end.parse().ok()?)
    };
    Some((start.parse().ok()?, end))
}

#[derive(Default)]
struct Observations {
    requests: Vec<CapturedRange>,
    ranged: usize,
    active: usize,
    max_active: usize,
}

struct ActiveRange<'a>(&'a Mutex<Observations>);

impl Drop for ActiveRange<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().active -= 1;
    }
}

/// A running HTTP/1.1 origin. Dropping it stops acceptance and closes active connections.
pub struct RangeOrigin {
    endpoint: String,
    observations: Arc<Mutex<Observations>>,
    server: JoinHandle<()>,
}

impl RangeOrigin {
    pub async fn spawn(config: RangeOriginConfig) -> Self {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .expect("bind range origin");
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let observations = Arc::new(Mutex::new(Observations::default()));
        let state = observations.clone();
        let config = Arc::new(config);
        let server = tokio::spawn(async move {
            let mut clients = JoinSet::new();
            loop {
                tokio::select! {
                    result = listener.accept() => {
                        let Ok((stream, _)) = result else { break };
                        let config = config.clone();
                        let state = state.clone();
                        clients.spawn(async move {
                            // Readers may abandon a body at any time.
                            let _ = serve(stream, &config, &state).await;
                        });
                    }
                    Some(result) = clients.join_next(), if !clients.is_empty() => {
                        result.expect("range origin connection task");
                    }
                }
            }
        });
        Self {
            endpoint,
            observations,
            server,
        }
    }

    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }

    pub fn url(&self, path: &str) -> String {
        format!("{}/{}", self.endpoint, path.trim_start_matches('/'))
    }

    pub fn requests(&self) -> Vec<CapturedRange> {
        self.observations.lock().unwrap().requests.clone()
    }

    pub fn ranged_request_count(&self) -> usize {
        self.observations.lock().unwrap().ranged
    }

    pub fn in_flight_ranged(&self) -> usize {
        self.observations.lock().unwrap().active
    }

    /// Wait for stalled ranged requests to arrive or disconnect.
    pub async fn wait_for_in_flight_ranged(&self, expected: usize) {
        tokio::time::timeout(crate::HANG_GUARD, async {
            while self.in_flight_ranged() != expected {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| {
            panic!(
                "expected {expected} active ranges, saw {}",
                self.in_flight_ranged()
            )
        });
    }

    pub fn max_in_flight_ranged(&self) -> usize {
        self.observations.lock().unwrap().max_active
    }
}

impl Drop for RangeOrigin {
    fn drop(&mut self) {
        self.server.abort();
    }
}

async fn serve(
    mut stream: TcpStream,
    config: &RangeOriginConfig,
    observations: &Mutex<Observations>,
) -> io::Result<()> {
    let request = CapturedRange::read(&mut stream).await?;
    let ranged = request.header("range").is_some();
    let part = {
        let mut state = observations.lock().unwrap();
        state.requests.push(request.clone());
        ranged.then(|| {
            state.ranged += 1;
            state.active += 1;
            state.max_active = state.max_active.max(state.active);
            (state.ranged, ActiveRange(observations))
        })
    };
    let fault = |kind: fn(usize) -> RangeFault| {
        part.as_ref()
            .is_some_and(|(n, _)| config.faults.contains(&kind(*n)))
    };
    if fault(RangeFault::WithholdHeadersOnPart) {
        // A blocked read wakes when the client abandons the request.
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        return Ok(());
    }

    if let Some((marker, json)) = &config.metadata_route
        && !request.target.contains(marker)
    {
        write_head(
            &mut stream,
            "200 OK",
            json.len(),
            "Content-Type: application/json\r\n",
        )
        .await?;
        return write_body(&mut stream, json.as_bytes(), config).await;
    }

    let etag = config.etag.as_deref().map(|value| {
        if value.starts_with('"') || value.starts_with("W/\"") {
            value.to_owned()
        } else {
            format!("\"{value}\"")
        }
    });
    let gcs_headers = match config.gcs_media {
        Some(media) => {
            let ordinal = part.as_ref().map_or(0, |(n, _)| *n);
            let since = |kind: fn(usize) -> RangeFault| {
                (1..=ordinal)
                    .filter(|n| config.faults.contains(&kind(*n)))
                    .count() as u64
            };
            match gcs_media_answer(&request, media, since) {
                Ok(headers) => Some(headers),
                Err(status) => return write_head(&mut stream, status, 0, "").await,
            }
        }
        None => None,
    };
    if gcs_headers.is_none()
        && !preconditions_met(&request, etag.as_deref(), config.last_modified.as_ref())
    {
        return write_head(&mut stream, "412 Precondition Failed", 0, "").await;
    }
    if fault(RangeFault::Redirect307OnPart) {
        return write_head(
            &mut stream,
            "307 Temporary Redirect",
            0,
            "Location: /moved\r\n",
        )
        .await;
    }
    if fault(RangeFault::Forbid403OnPart) {
        return write_head(&mut stream, "403 Forbidden", 0, "").await;
    }
    if fault(RangeFault::Gone410OnPart) {
        return write_head(&mut stream, "410 Gone", 0, "").await;
    }
    if fault(RangeFault::Reject400OnPart) {
        return write_head(&mut stream, "400 Bad Request", 0, "").await;
    }
    if fault(RangeFault::Unavailable503OnPart) {
        return write_head(&mut stream, "503 Service Unavailable", 0, "").await;
    }
    if fault(RangeFault::Throttle429OnPart) {
        return write_head(
            &mut stream,
            "429 Too Many Requests",
            0,
            "Retry-After: 1\r\n",
        )
        .await;
    }

    let mut headers = String::new();
    let mut object = config.object.as_slice();
    if let Some((name, value, variant)) = &config.varied_object {
        write!(headers, "Vary: {name}\r\n").unwrap();
        if request.header(name) == Some(value.as_str()) {
            object = variant.as_slice();
        }
    }
    let total = object.len() as u64;
    let mut body = Cow::Borrowed(object);
    let mut status = "200 OK";
    if ranged && config.honour_ranges && !fault(RangeFault::ServeFullBodyOnPart) {
        let span = request.range.and_then(|(start, end)| {
            let end = end.unwrap_or(u64::MAX).min(total.saturating_sub(1));
            (start < total && start <= end).then_some(start..=end)
        });
        let Some(span) = span.filter(|_| !fault(RangeFault::Reject416OnPart)) else {
            return write_head(
                &mut stream,
                "416 Range Not Satisfiable",
                0,
                &format!("Content-Range: bytes */{total}\r\n"),
            )
            .await;
        };
        let (start, end) = span.into_inner();
        let reported_total = total + u64::from(fault(RangeFault::ChangeTotalOnPart));
        let shift = u64::from(fault(RangeFault::ShiftRangeOnPart));
        write!(
            headers,
            "Content-Range: bytes {}-{}/{reported_total}\r\n",
            start + shift,
            end + shift
        )
        .unwrap();
        body = Cow::Borrowed(&object[start as usize..=end as usize]);
        status = "206 Partial Content";
    }

    if fault(RangeFault::ChangeEtagOnPart) {
        let changed = if etag.as_deref() == Some("\"changed\"") {
            "changed-again"
        } else {
            "changed"
        };
        write!(headers, "ETag: \"{changed}\"\r\n").unwrap();
    } else if let Some(etag) = etag {
        write!(headers, "ETag: {etag}\r\n").unwrap();
    }
    if let Some((modified, date)) = &config.last_modified {
        write!(headers, "Last-Modified: {modified}\r\nDate: {date}\r\n").unwrap();
    }
    if let Some(gcs_headers) = &gcs_headers {
        headers.push_str(gcs_headers);
    }
    for (name, value) in &config.extra_headers {
        write!(headers, "{name}: {value}\r\n").unwrap();
    }
    if fault(RangeFault::ShortChunkedPart) {
        let head = format!(
            "HTTP/1.1 {status}\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n{headers}\r\n"
        );
        stream.write_all(head.as_bytes()).await?;
        let len = body.len() / 2;
        if len != 0 {
            stream.write_all(format!("{len:x}\r\n").as_bytes()).await?;
            write_body(&mut stream, &body[..len], config).await?;
            stream.write_all(b"\r\n").await?;
        }
        return stream.write_all(b"0\r\n\r\n").await;
    }
    if fault(RangeFault::Stall403BodyOnPart) {
        write_head(&mut stream, "403 Forbidden", body.len() + 1, "").await?;
        stream.write_all(&body).await?;
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        return Ok(());
    }
    write_head(&mut stream, status, body.len(), &headers).await?;
    let stall_after = if ranged {
        fault(RangeFault::StallPart).then_some(0)
    } else {
        config.stall_full_body_after
    };
    if let Some(len) = stall_after {
        stream.write_all(&body[..len.min(body.len())]).await?;
        // A blocked read wakes when the client abandons the response.
        tokio::io::copy(&mut stream, &mut tokio::io::sink()).await?;
        return Ok(());
    }
    if fault(RangeFault::CorruptPart) && !body.is_empty() {
        body.to_mut()[0] ^= 1;
    }
    let len = if fault(RangeFault::TruncateAfterFirstByte) {
        body.len().min(1)
    } else if fault(RangeFault::TruncatePart) {
        body.len() / 2
    } else {
        body.len()
    };
    write_body(&mut stream, &body[..len], config).await
}

/// Evaluate a request against the emulated GCS media endpoint. Returns the
/// object's validator headers, or the status that refuses the request.
fn gcs_media_answer(
    request: &CapturedRange,
    media: GcsMedia,
    since: impl Fn(fn(usize) -> RangeFault) -> u64,
) -> Result<String, &'static str> {
    let generation = media.generation + since(RangeFault::ReplaceObjectOnPart);
    let metageneration = 1 + since(RangeFault::UpdateMetadataOnPart);
    let etag = format!("CK{generation}EA{metageneration}=");
    let query = request
        .target
        .split_once('?')
        .map_or("", |(_, query)| query);
    let param = |name: &str| {
        query
            .split('&')
            .find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
    };
    let generation_text = generation.to_string();
    if param("generation").is_some_and(|value| value != generation_text) {
        return Err("404 Not Found");
    }
    if param("ifGenerationMatch").is_some_and(|value| value != generation_text)
        || request
            .header("if-match")
            .is_some_and(|tag| tag != "*" && tag != etag)
    {
        return Err("412 Precondition Failed");
    }
    // The JSON API lists these CORS selectors on its media responses, the 200
    // and the 206 alike, as separate Vary lines.
    Ok(format!(
        "ETag: {etag}\r\nx-goog-generation: {generation}\r\nx-goog-metageneration: {metageneration}\r\n\
         Vary: X-Goog-Allowed-Resources\r\nVary: Origin\r\nVary: X-Origin\r\n"
    ))
}

fn preconditions_met(
    request: &CapturedRange,
    etag: Option<&str>,
    last_modified: Option<&(String, String)>,
) -> bool {
    if let Some(tags) = request.header("if-match")
        && tags != "*"
    {
        // A comma inside a quoted opaque tag is part of the tag.
        let mut quoted = false;
        let mut candidates = tags.split(|c| {
            if c == '"' {
                quoted = !quoted;
            }
            c == ',' && !quoted
        });
        if !etag.is_some_and(|tag| tag.starts_with('"') && candidates.any(|v| v.trim() == tag)) {
            return false;
        }
    }
    if let Some((modified, _)) = last_modified
        && let Some(since) = request.header("if-unmodified-since")
        && let (Ok(modified), Ok(since)) = (
            httpdate::parse_http_date(modified),
            httpdate::parse_http_date(since),
        )
    {
        return modified <= since;
    }
    true
}

async fn write_head(
    stream: &mut TcpStream,
    status: &str,
    len: usize,
    headers: &str,
) -> io::Result<()> {
    let head =
        format!("HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {len}\r\n{headers}\r\n");
    stream.write_all(head.as_bytes()).await
}

async fn write_body(
    stream: &mut TcpStream,
    body: &[u8],
    config: &RangeOriginConfig,
) -> io::Result<()> {
    if config.bytes_per_tick == 0 || config.tick.is_zero() {
        return stream.write_all(body).await;
    }
    for chunk in body.chunks(config.bytes_per_tick) {
        tokio::time::sleep(config.tick).await;
        stream.write_all(chunk).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::HANG_GUARD;
    use tokio::io::AsyncReadExt;
    use tokio::time::{Instant, timeout};

    const MODIFIED: &str = "Fri, 02 Dec 1994 08:49:37 GMT";
    const DATE: &str = "Sat, 03 Dec 1994 08:49:37 GMT";

    fn config() -> RangeOriginConfig {
        RangeOriginConfig {
            object: Arc::new(b"abcdefgh".to_vec()),
            etag: Some("v1".into()),
            last_modified: Some((MODIFIED.into(), DATE.into())),
            extra_headers: vec![("X-Object".into(), "sample".into())],
            ..Default::default()
        }
    }

    async fn send(origin: &RangeOrigin, target: &str, headers: &str) -> TcpStream {
        let addr = origin.endpoint().strip_prefix("http://").unwrap();
        let mut stream = TcpStream::connect(addr).await.unwrap();
        let head = format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n{headers}\r\n");
        stream.write_all(head.as_bytes()).await.unwrap();
        stream
    }

    async fn get(origin: &RangeOrigin, target: &str, headers: &str) -> (String, String) {
        let mut stream = send(origin, target, headers).await;
        let mut raw = String::new();
        timeout(HANG_GUARD, stream.read_to_string(&mut raw))
            .await
            .unwrap()
            .unwrap();
        let (head, body) = raw.split_once("\r\n\r\n").unwrap();
        (head.to_owned(), body.to_owned())
    }

    #[tokio::test]
    async fn serves_whole_and_inclusive_ranges_and_captures_wire_requests() {
        let origin = RangeOrigin::spawn(config()).await;
        let (head, body) = get(&origin, "/whole", "").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(head.contains("Content-Length: 8"));
        assert!(head.contains("X-Object: sample"));
        assert_eq!(body, "abcdefgh");
        assert_eq!(origin.max_in_flight_ranged(), 0);

        let (head, body) = get(&origin, "/part?x=1", "rAnGe: bytes=2-5\r\n").await;
        assert!(head.starts_with("HTTP/1.1 206 Partial Content"));
        assert!(head.contains("Content-Range: bytes 2-5/8"));
        assert!(head.contains("Content-Length: 4"));
        assert!(head.contains("ETag: \"v1\""));
        assert!(head.contains("X-Object: sample"));
        assert_eq!(body, "cdef");
        for range in ["bytes=6-", "bytes=6-999"] {
            let (head, body) = get(&origin, "/tail", &format!("Range: {range}\r\n")).await;
            assert!(head.contains("Content-Range: bytes 6-7/8"));
            assert_eq!(body, "gh");
        }
        for range in ["bytes=8-", "bytes=6-5", "bytes=1-2,4-5"] {
            let (head, body) = get(&origin, "/bad", &format!("Range: {range}\r\n")).await;
            assert!(head.starts_with("HTTP/1.1 416"));
            assert!(head.contains("Content-Range: bytes */8"));
            assert!(body.is_empty());
        }
        let log = origin.requests();
        assert_eq!(log.len(), 7);
        assert_eq!(log[0].target, "/whole");
        assert_eq!(log[0].range, None);
        assert_eq!(log[1].target, "/part?x=1");
        assert_eq!(log[1].range, Some((2, Some(5))));
        assert_eq!(log[1].header("Range"), Some("bytes=2-5"));
        assert_eq!(log[2].range, Some((6, None)));
        assert_eq!(origin.ranged_request_count(), 6);
        assert_eq!(origin.in_flight_ranged(), 0);
    }

    #[tokio::test]
    async fn gcs_media_matches_the_json_apis_observed_preconditions() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            object: Arc::new(b"abcdefgh".to_vec()),
            gcs_media: Some(GcsMedia { generation: 7 }),
            faults: vec![
                RangeFault::UpdateMetadataOnPart(2),
                RangeFault::ReplaceObjectOnPart(3),
            ],
            ..Default::default()
        })
        .await;
        let (head, body) = get(&origin, "/o?alt=media", "").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"), "{head}");
        for line in [
            "ETag: CK7EA1=",
            "x-goog-generation: 7",
            "x-goog-metageneration: 1",
            "Vary: X-Goog-Allowed-Resources",
            "Vary: Origin",
            "Vary: X-Origin",
        ] {
            assert!(head.lines().any(|actual| actual == line), "{line}: {head}");
        }
        assert_eq!(body, "abcdefgh");
        // Ranged requests 1..=4: the bare tag matches, a quoted one does not.
        let (head, _) = get(
            &origin,
            "/o?alt=media",
            "Range: bytes=0-1\r\nIf-Match: CK7EA1=\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 206"), "{head}");
        let (head, _) = get(
            &origin,
            "/o?alt=media&generation=7",
            "Range: bytes=0-1\r\nIf-Match: \"CK7EA2=\"\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 412"), "{head}");
        // From part 3 on, generation 8 is live and generation 7 is gone.
        let (head, _) = get(&origin, "/o?alt=media&generation=7", "Range: bytes=0-1\r\n").await;
        assert!(head.starts_with("HTTP/1.1 404"), "{head}");
        let (head, _) = get(
            &origin,
            "/o?alt=media&ifGenerationMatch=7",
            "Range: bytes=0-1\r\n",
        )
        .await;
        assert!(head.starts_with("HTTP/1.1 412"), "{head}");
    }

    #[tokio::test]
    async fn enforces_etag_and_date_preconditions() {
        let origin = RangeOrigin::spawn(config()).await;
        for (header, status) in [
            ("If-Match: \"v1\"", "206"),
            ("If-Match: W/\"v1\"", "412"),
            ("If-Match: \"other\"", "412"),
            ("If-Match: *", "206"),
            ("If-Unmodified-Since: Wed, 30 Nov 1994 08:49:37 GMT", "412"),
            ("If-Unmodified-Since: Fri, 02 Dec 1994 08:49:37 GMT", "206"),
            ("If-Unmodified-Since: Sat, 03 Dec 1994 08:49:37 GMT", "206"),
        ] {
            let (head, _) = get(
                &origin,
                "/object",
                &format!("{header}\r\nRange: bytes=0-0\r\n"),
            )
            .await;
            assert!(
                head.starts_with(&format!("HTTP/1.1 {status} ")),
                "{header}: {head}"
            );
            if status == "206" {
                assert!(head.contains(&format!("Last-Modified: {MODIFIED}")));
                assert!(head.contains(&format!("Date: {DATE}")));
            }
        }
    }

    #[tokio::test]
    async fn metadata_and_range_ignoring_media_share_one_endpoint() {
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            honour_ranges: false,
            metadata_route: Some(("alt=media".into(), r#"{"size":"8"}"#.into())),
            ..config()
        })
        .await;
        let (head, body) = get(&origin, "/obj?fields=size", "").await;
        assert!(head.contains("Content-Type: application/json"));
        assert_eq!(body, r#"{"size":"8"}"#);
        let (head, body) = get(&origin, "/obj?alt=media", "Range: bytes=1-1\r\n").await;
        assert!(head.starts_with("HTTP/1.1 200 OK"));
        assert!(!head.contains("Content-Range"));
        assert_eq!(body, "abcdefgh");
    }

    #[tokio::test]
    async fn faults_apply_only_to_the_numbered_ranged_request() {
        use RangeFault::*;
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            faults: vec![
                ServeFullBodyOnPart(1),
                ChangeEtagOnPart(2),
                CorruptPart(3),
                TruncatePart(4),
                Forbid403OnPart(5),
                ChangeTotalOnPart(6),
                ShiftRangeOnPart(7),
                Reject416OnPart(8),
            ],
            ..config()
        })
        .await;
        let _ = get(&origin, "/obj", "").await;
        let part = || get(&origin, "/obj", "Range: bytes=1-4\r\nIf-Match: \"v1\"\r\n");
        let (head, body) = part().await;
        assert!(head.starts_with("HTTP/1.1 200"));
        assert_eq!(body, "abcdefgh");
        let (head, _) = part().await;
        assert!(head.starts_with("HTTP/1.1 206"));
        assert!(head.contains("ETag: \"changed\""));
        let (_, body) = part().await;
        assert_eq!(body.as_bytes(), &[b'b' ^ 1, b'c', b'd', b'e']);
        let (head, body) = part().await;
        assert!(head.contains("Content-Length: 4"));
        assert_eq!(body, "bc");
        assert!(part().await.0.starts_with("HTTP/1.1 403"));
        assert!(part().await.0.contains("Content-Range: bytes 1-4/9"));
        assert!(part().await.0.contains("Content-Range: bytes 2-5/8"));
        let (head, _) = part().await;
        assert!(head.starts_with("HTTP/1.1 416"));
        assert!(head.contains("Content-Range: bytes */8"));
        let (head, body) = part().await;
        assert!(head.contains("Content-Range: bytes 1-4/8"));
        assert!(head.contains("ETag: \"v1\""));
        assert_eq!(body, "bcde");
    }

    #[tokio::test]
    async fn stalled_body_counts_as_active_until_client_disconnects() {
        let tick = Duration::from_millis(5);
        let origin = RangeOrigin::spawn(RangeOriginConfig {
            bytes_per_tick: 1,
            tick,
            faults: vec![RangeFault::StallPart(1)],
            ..config()
        })
        .await;
        let mut stalled = BufReader::new(send(&origin, "/stall", "Range: bytes=1-2\r\n").await);
        timeout(HANG_GUARD, async {
            let mut line = String::new();
            loop {
                line.clear();
                assert_ne!(stalled.read_line(&mut line).await.unwrap(), 0);
                if line == "\r\n" {
                    break;
                }
            }
        })
        .await
        .unwrap();
        assert_eq!(origin.in_flight_ranged(), 1);
        let started = Instant::now();
        let (_, body) = get(&origin, "/part", "Range: bytes=3-6\r\n").await;
        assert_eq!(body, "defg");
        assert!(started.elapsed() >= tick * 3);
        assert_eq!(origin.max_in_flight_ranged(), 2);
        assert_eq!(origin.in_flight_ranged(), 1);
        drop(stalled);
        timeout(HANG_GUARD, async {
            while origin.in_flight_ranged() != 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
