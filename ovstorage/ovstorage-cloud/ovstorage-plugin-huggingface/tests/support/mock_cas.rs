// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! A loopback mock of the Xet content-addressed store (CAS) a Storage
//! Bucket write, and a repository write of a stream past its read-ahead,
//! upload to through hf-xet.
//!
//! hf-xet speaks HTTP/1.1 with keep-alive, streams xorb and shard bodies
//! with an explicit `Content-Length`, and treats every non-`404` error on
//! its dedup, xorb and shard routes as retryable with minutes of backoff.
//! The shared [`ovstorage_plugin_test::Responder`] answers an unscripted
//! path with `400` and closes every connection, so a CAS needs its own
//! listener: one that serves hf-xet's route table by default, reads every
//! body in full before answering (a body left unread is a connection error
//! on the client's side, and with it the retry loop), and records what it
//! saw. The listener runs on its own tokio runtime, so a test's own runtime
//! flavour never gates the mock's progress.
//!
//! Routes, as hf-xet 1.8 sends them: `GET /v1/chunks/default/{hash}` is
//! the global-dedup probe and answers `404` (the one route where that is
//! the normal answer); `POST /v1/xorb-grants/default/{hash}` answers `404`
//! so the client falls back to the direct `POST /v1/xorbs/default/{hash}`
//! (`200 {"was_inserted":true}`); `POST /v2/shards` answers the NDJSON
//! stream ending in `{"type":"result"}`, or `404` when the mock is started
//! without v2 shards so `POST /v1/shards` (`200 {"result":1}`) is exercised;
//! `POST /v1/telemetry` answers `200` so a telemetry document, should one
//! ever be sent, is captured rather than retried. Anything else is `404`.
//! `GET /v1/reconstructions/{hash}` is the route a Storage Bucket write asks
//! after its batch, with the store's token and `Range: bytes=0-0`: it
//! answers `200` with an empty reconstruction for a file a shard this CAS
//! accepted registered and `404` for any other hash, each carrying
//! [`RECONSTRUCTION_REQUEST_ID`] as `x-request-id`. A registration outlives
//! [`MockCas::clear`]. [`MockCas::script_reconstructions`] puts statuses
//! ahead of that rule, one per ask, and
//! [`MockCas::hold_reconstructions`] withholds the answers. A segment that
//! is not a hash (64 hexadecimal digits) is refused with `400`, as the
//! store refuses it, and takes nothing from that script;
//! [`MockCas::script_reconstruction_route`] scripts those answers.
//! A bearer named to [`MockCas::refuse_bearer`] is answered `401` on every
//! route that carries it, which hf-xet does not retry.
//!
//! A CAS started with [`MockCas::start_with_xorb_grants`] serves the xorb
//! route the Hub's store was observed to serve, where the default CAS
//! answers `404`. `POST /v1/xorb-grants/default/{hash}`, whose body is
//! `{"length", "checksum": {"algo": "crc64nvme", "value"}}`, answers `201`
//! with a grant `{"id", "method", "url", "headers"}`; the client sends the
//! xorb to that URL with the grant's headers and without the store's token,
//! answered `200`; `POST /v1/xorb-commits/default/{hash}/grant/{id}` then
//! answers `200`. The three statuses are the ones observed. What the client
//! does not log was not observed and is this mock's choice: the grant's
//! method (`PUT`), its URL ([`GRANT_UPLOAD_PREFIX`] and the grant's id, on
//! the mock's own origin) and its header map (one header, [`GRANT_HEADER`],
//! naming the grant). A grant asked for a xorb the CAS has already committed
//! answers `200`, which the client reads as stored; a commit for a grant
//! nothing was uploaded to answers `404`, which the client answers with a
//! new grant; an upload to a URL no grant names answers `403`. The direct
//! `POST /v1/xorbs/..` stays served.
//!
//! A test can hold the answer that registers a shard with
//! [`MockCas::hold_shard_registration`]: the request is read and captured,
//! and the `200` is written only when the test releases the [`ShardHold`],
//! which is how a test observes what a write has sent while its commit is
//! still unanswered.
//!
//! A test can hold the answer to every xorb upload with
//! [`MockCas::hold_xorb_uploads`]: each xorb body is read in full, only its
//! length kept, and its `200` is written only when the test releases the
//! [`XorbHold`]. A xorb upload is the request that carries a xorb's bytes,
//! on either route: the direct `POST`, or the upload to a grant's URL.
//! hf-xet takes no more of a write's bytes once its upload
//! slots are held by unanswered xorbs, so this is how a test stalls a
//! streamed write at the store and observes how far its stream was pulled.
//! A held xorb answer is bounded by [`ResponseGate::LEAKED_HOLD_BACKSTOP`]:
//! past it the CAS answers by itself. [`MockCas::on_xorb_answered`] reports
//! each xorb the CAS acknowledges, with its body length, as the answer is
//! written.
//!
//! [`MockCas::registered_files`] decodes the shards the CAS accepted, as
//! hf-xet wrote them: an oracle for the xet hash, the SHA-256 and the size a
//! write registered that is independent of the plugin.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::Ipv4Addr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ovstorage_plugin_test::ResponseGate;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use xet_core_structures::metadata_shard::file_structs::MDBFileInfo;
use xet_core_structures::metadata_shard::shard_format::MDBShardFileHeader;

/// The path prefix of the URL a xorb upload grant names; the grant's id
/// follows it.
pub const GRANT_UPLOAD_PREFIX: &str = "/grant-uploads/";

/// The one header a xorb upload grant asks its upload to carry; its value is
/// the grant's id.
pub const GRANT_HEADER: &str = "x-mock-xorb-grant";

/// The `x-request-id` every answer on the reconstruction route carries.
pub const RECONSTRUCTION_REQUEST_ID: &str = "01BBBBBBBBBBBBBBBBBBBBBBBB";

/// `GET` — the route a file's reconstruction is asked on; the file's xet
/// hash follows it.
pub const RECONSTRUCTION_PREFIX: &str = "/v1/reconstructions/";

/// One request the CAS served: its line, headers, body length and the
/// status its answer carries. Bodies are counted; a shard body (`POST /v2/shards`
/// or `/v1/shards`) is kept too, so a test can decode what the commit
/// registered, and so is the body of a xorb upload grant request.
#[derive(Clone, Debug)]
pub struct CasCapture {
    pub method: String,
    pub path: String,
    pub headers: Vec<(String, String)>,
    pub body_len: usize,
    /// The body bytes on a shard route and of a xorb upload grant request;
    /// `None` elsewhere.
    pub body: Option<Vec<u8>>,
    pub status: u16,
}

impl CasCapture {
    /// Header lookup, case-insensitive.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }

    /// Whether the request is on the route `method` + `path_prefix`.
    pub fn is(&self, method: &str, path_prefix: &str) -> bool {
        self.method == method && self.path.starts_with(path_prefix)
    }

    /// Whether the request is an upload to a grant's URL: the one store
    /// request the client sends without the store's token.
    pub fn is_grant_upload(&self) -> bool {
        self.method == "PUT" && self.path.starts_with(GRANT_UPLOAD_PREFIX)
    }
}

/// One file entry of a shard the CAS received, decoded as hf-xet wrote it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShardFile {
    /// The file's xet hash, as lowercase hex.
    pub xet_hash: String,
    /// The SHA-256 the entry's metadata extension carries, as lowercase
    /// hex; `None` for an entry registered without one.
    pub sha256: Option<String>,
    /// The file's size: the sum of its segments' unpacked bytes.
    pub size: u64,
}

/// The file entries of one shard body: the header, then entries up to the
/// bookend.
pub fn shard_files(body: &[u8]) -> Vec<ShardFile> {
    let mut cursor = std::io::Cursor::new(body);
    MDBShardFileHeader::deserialize(&mut cursor).expect("the shard header decodes");
    let mut files = Vec::new();
    while let Some(info) = MDBFileInfo::deserialize(&mut cursor).expect("a file-info entry decodes")
    {
        files.push(ShardFile {
            xet_hash: info.metadata.file_hash.hex(),
            sha256: info.metadata_ext.as_ref().map(|ext| ext.sha256.hex()),
            size: info.file_size(),
        });
    }
    files
}

/// A hold a test places on the answer that registers a shard. The CAS reads
/// and captures the shard request as usual, then waits here before writing
/// the `200`, so the test can inspect what has and has not been sent while
/// hf-xet's commit is still waiting. The hold ends when the test calls
/// [`Self::release`] or drops the handle; the CAS never answers on its own
/// clock. The wait runs as a task on the CAS runtime, which stops with the
/// [`MockCas`], so a hold never outlives its mock.
pub struct ShardHold {
    arrivals: watch::Receiver<usize>,
    release: watch::Sender<bool>,
}

impl ShardHold {
    /// Wait until a shard registration has been read and captured, for at
    /// most [`ResponseGate::DEFAULT_REQUEST_WAIT`].
    ///
    /// # Panics
    ///
    /// Panics when none arrives in time: the write never reached its commit.
    pub async fn wait_requested(&self) {
        let mut arrivals = self.arrivals.clone();
        let arrived = tokio::time::timeout(
            ResponseGate::DEFAULT_REQUEST_WAIT,
            arrivals.wait_for(|count| *count > 0),
        )
        .await;
        assert!(
            matches!(arrived, Ok(Ok(_))),
            "ShardHold: no shard registration reached the CAS within {:?}",
            ResponseGate::DEFAULT_REQUEST_WAIT
        );
    }

    /// Let the CAS write the held answer.
    pub fn release(&self) {
        self.release.send_replace(true);
    }
}

/// A hold a test places on the answer to every reconstruction ask. The CAS
/// captures the request and then waits here before writing its answer. The
/// hold ends when the test calls [`Self::release`] or drops the handle.
pub struct ReconstructionHold {
    arrivals: watch::Receiver<usize>,
    release: watch::Sender<bool>,
}

impl ReconstructionHold {
    /// Wait until a reconstruction ask has been captured, for at most
    /// [`ResponseGate::DEFAULT_REQUEST_WAIT`].
    ///
    /// # Panics
    ///
    /// Panics when none arrives in time: the write never asked the store.
    pub async fn wait_requested(&self) {
        let mut arrivals = self.arrivals.clone();
        let arrived = tokio::time::timeout(
            ResponseGate::DEFAULT_REQUEST_WAIT,
            arrivals.wait_for(|count| *count > 0),
        )
        .await;
        assert!(
            matches!(arrived, Ok(Ok(_))),
            "ReconstructionHold: no reconstruction ask reached the CAS within {:?}",
            ResponseGate::DEFAULT_REQUEST_WAIT
        );
    }

    /// Let the CAS write the held answers.
    pub fn release(&self) {
        self.release.send_replace(true);
    }
}

/// A hold a test places on the answer to every xorb upload. The CAS reads
/// each xorb body in full, keeping only its length, captures the request,
/// and then waits here before writing the `200`, so the uploads stay in
/// flight on the client's side for as long as the test needs. The hold ends
/// when the test calls [`Self::release`] or drops the handle, and a held
/// answer waits no longer than [`ResponseGate::LEAKED_HOLD_BACKSTOP`]: past
/// it the CAS answers by itself, and the assertions of the test that leaked
/// the hold fail on what follows.
pub struct XorbHold {
    arrivals: watch::Receiver<usize>,
    release: watch::Sender<bool>,
}

impl XorbHold {
    /// How long [`Self::wait_held`] waits for the uploads it was asked for.
    pub const HELD_WAIT: Duration = Duration::from_secs(60);

    /// Wait until `count` xorb uploads have been read in full and are held
    /// unanswered, for at most [`Self::HELD_WAIT`].
    ///
    /// # Panics
    ///
    /// Panics when fewer arrive in time, naming how many did.
    pub async fn wait_held(&self, count: usize) {
        let mut arrivals = self.arrivals.clone();
        let arrived =
            tokio::time::timeout(Self::HELD_WAIT, arrivals.wait_for(|held| *held >= count)).await;
        assert!(
            matches!(arrived, Ok(Ok(_))),
            "XorbHold: {} of {count} xorb uploads reached the CAS within {:?}",
            self.held(),
            Self::HELD_WAIT
        );
    }

    /// How many xorb uploads the CAS has read in full under this hold.
    pub fn held(&self) -> usize {
        *self.arrivals.borrow()
    }

    /// Let the CAS write every held answer, and answer later xorbs at once.
    pub fn release(&self) {
        self.release.send_replace(true);
    }
}

/// Whether `segment` has the shape of a xet hash: 64 hexadecimal digits.
fn is_xet_hash(segment: &str) -> bool {
    segment.len() == 64 && segment.bytes().all(|byte| byte.is_ascii_hexdigit())
}

/// The CAS side of a [`ShardHold`], a [`ReconstructionHold`] or an
/// [`XorbHold`].
struct Held {
    arrivals: watch::Sender<usize>,
    released: watch::Receiver<bool>,
}

/// What a test asked to be told about each acknowledged xorb.
type XorbObserver = Arc<dyn Fn(usize) + Send + Sync>;

/// One xorb upload grant the CAS issued.
struct Grant {
    /// The xorb the grant was asked for, as the request path spelled it.
    xorb: String,
    /// Whether an upload to the grant's URL has been read in full.
    uploaded: bool,
}

/// The grant side of a CAS started with [`MockCas::start_with_xorb_grants`].
struct Grants {
    /// `http://127.0.0.1:<port>`: the origin a grant's URL is on.
    origin: String,
    /// The grants issued so far, by id.
    issued: HashMap<String, Grant>,
    /// The xorbs committed through a grant, as their request paths spelled
    /// them.
    committed: HashSet<String>,
}

struct CasState {
    captures: Vec<CasCapture>,
    /// The xorb upload grants, when the CAS serves them; `None` answers
    /// `404` on the grant route so the client posts each xorb directly.
    grants: Option<Grants>,
    /// Whether `POST /v2/shards` is served; `false` answers `404` there so
    /// the client falls back to `POST /v1/shards`.
    v2_shards: bool,
    /// The `Authorization` value answered `401` on every route; `None`
    /// refuses nothing.
    refused_bearer: Option<String>,
    /// The hold on shard registrations, when a test placed one.
    shard_hold: Option<Held>,
    /// The hold on xorb upload answers, when a test placed one.
    xorb_hold: Option<Held>,
    /// Called with the body length of each xorb as its `200` is written.
    xorb_observer: Option<XorbObserver>,
    /// How many xorb uploads have been answered `200`.
    xorbs_answered: usize,
    /// The xet hashes of the files the accepted shards registered.
    registered: HashSet<String>,
    /// The statuses the next reconstruction asks are answered with, in
    /// order, ahead of the registration rule; `0` closes the connection
    /// with no answer.
    reconstruction_script: VecDeque<u16>,
    /// The statuses the next reconstruction asks for a segment that is no
    /// hash are answered with, in order, ahead of the `400`.
    reconstruction_route_script: VecDeque<u16>,
    /// The hold on reconstruction answers, when a test placed one.
    reconstruction_hold: Option<Held>,
}

/// `POST` — the route a xorb upload grant is asked on; the xorb's key
/// (`default/{hash}`) follows it.
const GRANT_REQUEST_PREFIX: &str = "/v1/xorb-grants/";

/// `POST` — the route a granted upload is committed on; the xorb's key,
/// `/grant/` and the grant's id follow it.
const GRANT_COMMIT_PREFIX: &str = "/v1/xorb-commits/";

impl Grants {
    /// Answer a grant request for `xorb`: `200` when the xorb is already
    /// committed, else `201` with a new grant.
    fn issue(&mut self, xorb: &str) -> (u16, &'static str, Vec<u8>) {
        if self.committed.contains(xorb) {
            return (200, "application/json", b"{}".to_vec());
        }
        let id = format!("grant-{}", self.issued.len() + 1);
        let grant = format!(
            r#"{{"id":"{id}","method":"PUT","url":"{}{GRANT_UPLOAD_PREFIX}{id}","headers":{{"{GRANT_HEADER}":"{id}"}}}}"#,
            self.origin
        );
        self.issued.insert(
            id,
            Grant {
                xorb: xorb.to_string(),
                uploaded: false,
            },
        );
        (201, "application/json", grant.into_bytes())
    }

    /// Commit the upload a grant took, named as `{xorb}/grant/{id}`; `false`
    /// when no upload reached that grant for that xorb.
    fn commit(&mut self, named: &str) -> bool {
        let Some((xorb, id)) = named.split_once("/grant/") else {
            return false;
        };
        let uploaded = self
            .issued
            .get(id)
            .is_some_and(|grant| grant.uploaded && grant.xorb == xorb);
        if uploaded {
            self.committed.insert(xorb.to_string());
        }
        uploaded
    }
}

/// The mock CAS listener; stops on drop.
pub struct MockCas {
    url: String,
    state: Arc<Mutex<CasState>>,
    runtime: Option<tokio::runtime::Runtime>,
}

impl MockCas {
    /// Start a CAS that serves `POST /v2/shards`.
    pub fn start() -> Self {
        Self::start_with(true, false)
    }

    /// Start a CAS that answers `404` on `POST /v2/shards`, so the client
    /// registers its shard through `POST /v1/shards`.
    pub fn start_without_v2_shards() -> Self {
        Self::start_with(false, false)
    }

    /// Start a CAS that grants xorb uploads as the Hub's store does:
    /// `POST /v1/xorb-grants/default/{hash}`, whose body is `{"length",
    /// "checksum": {"algo": "crc64nvme", "value"}}`, answers `201` with a
    /// grant `{"id", "method", "url", "headers"}` whose `url` is on this
    /// origin; the upload to that URL answers `200`; and
    /// `POST /v1/xorb-commits/default/{hash}/grant/{id}` answers `200`. A
    /// grant asked for a xorb this CAS has already committed answers `200`,
    /// which the client reads as stored, and a commit for a grant nothing
    /// was uploaded to answers `404`.
    pub fn start_with_xorb_grants() -> Self {
        Self::start_with(true, true)
    }

    fn start_with(v2_shards: bool, xorb_grants: bool) -> Self {
        let listener =
            std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("cas listener binds");
        #[expect(
            clippy::disallowed_methods,
            reason = "tokio's from_std requires a non-blocking listener and owns every socket it accepts"
        )]
        listener
            .set_nonblocking(true)
            .expect("cas listener goes non-blocking");
        let addr = listener.local_addr().expect("cas listener address");
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .thread_name("ovs-test-cas")
            .enable_all()
            .build()
            .expect("cas runtime builds");
        let url = format!("http://{addr}");
        let state = Arc::new(Mutex::new(CasState {
            captures: Vec::new(),
            grants: xorb_grants.then(|| Grants {
                origin: url.clone(),
                issued: HashMap::new(),
                committed: HashSet::new(),
            }),
            v2_shards,
            refused_bearer: None,
            shard_hold: None,
            xorb_hold: None,
            xorb_observer: None,
            xorbs_answered: 0,
            registered: HashSet::new(),
            reconstruction_script: VecDeque::new(),
            reconstruction_route_script: VecDeque::new(),
            reconstruction_hold: None,
        }));
        let accept_state = state.clone();
        runtime.spawn(async move {
            let listener = TcpListener::from_std(listener).expect("cas listener registers");
            while let Ok((socket, _)) = listener.accept().await {
                let state = accept_state.clone();
                tokio::spawn(async move {
                    // A peer that hangs up mid-request is the client's failure to report.
                    let _ = serve(socket, state).await;
                });
            }
        });
        Self {
            url,
            state,
            runtime: Some(runtime),
        }
    }

    /// `http://127.0.0.1:<port>` with no trailing slash: the `casUrl` a
    /// write token names.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Answer `401` to every request whose bearer is `token` from here on,
    /// on every route that carries it: the store revoking a write token.
    /// Other bearers are served by the route table, and so is an upload to
    /// a grant's URL, which carries no bearer.
    pub fn refuse_bearer(&self, token: &str) {
        self.state.lock().expect("cas state").refused_bearer = Some(format!("Bearer {token}"));
    }

    /// Hold every answer that registers a shard (`200` on `POST /v2/shards`
    /// or `POST /v1/shards`) until the returned handle releases it or drops.
    /// A `404` on `/v2/shards` is not held, so the v1 fallback still starts.
    pub fn hold_shard_registration(&self) -> ShardHold {
        let (arrivals, seen) = watch::channel(0usize);
        let (release, released) = watch::channel(false);
        self.state.lock().expect("cas state").shard_hold = Some(Held { arrivals, released });
        ShardHold {
            arrivals: seen,
            release,
        }
    }

    /// Answer the next reconstruction asks with `statuses`, one each in
    /// order, whatever the CAS has registered; `0` closes the connection
    /// with no answer. Asks past the script follow the registration rule
    /// again. A script replaces the one before it.
    pub fn script_reconstructions(&self, statuses: &[u16]) {
        self.state.lock().expect("cas state").reconstruction_script =
            statuses.iter().copied().collect();
    }

    /// Answer the next reconstruction asks for a segment that is no hash
    /// with `statuses`, one each in order, in place of the `400`; `0`
    /// closes the connection with no answer. A script replaces the one
    /// before it.
    pub fn script_reconstruction_route(&self, statuses: &[u16]) {
        self.state
            .lock()
            .expect("cas state")
            .reconstruction_route_script = statuses.iter().copied().collect();
    }

    /// Hold the answer to every reconstruction ask until the returned
    /// handle releases it or drops.
    pub fn hold_reconstructions(&self) -> ReconstructionHold {
        let (arrivals, seen) = watch::channel(0usize);
        let (release, released) = watch::channel(false);
        self.state.lock().expect("cas state").reconstruction_hold =
            Some(Held { arrivals, released });
        ReconstructionHold {
            arrivals: seen,
            release,
        }
    }

    /// Hold the answer to every xorb upload (`200` on `POST /v1/xorbs/..`
    /// or on the upload to a grant's URL) until the returned handle
    /// releases it or drops, or until
    /// [`ResponseGate::LEAKED_HOLD_BACKSTOP`] has passed for that answer.
    /// The body is read in full first, so the client has sent the whole
    /// xorb and waits only for the acknowledgement. A refused upload
    /// (`401`) is not held.
    pub fn hold_xorb_uploads(&self) -> XorbHold {
        let (arrivals, seen) = watch::channel(0usize);
        let (release, released) = watch::channel(false);
        self.state.lock().expect("cas state").xorb_hold = Some(Held { arrivals, released });
        XorbHold {
            arrivals: seen,
            release,
        }
    }

    /// Call `observer` with the body length of each xorb upload as its `200`
    /// is written, after any hold on it has ended: the moment the store
    /// acknowledges those bytes. It runs on the CAS runtime.
    pub fn on_xorb_answered(&self, observer: impl Fn(usize) + Send + Sync + 'static) {
        self.state.lock().expect("cas state").xorb_observer = Some(Arc::new(observer));
    }

    /// How many xorb uploads the CAS has answered `200`; one whose answer is
    /// held is not among them.
    pub fn xorbs_answered(&self) -> usize {
        self.state.lock().expect("cas state").xorbs_answered
    }

    /// Every request read so far, in arrival order; a request whose answer
    /// is held is listed while the answer is withheld.
    pub fn captures(&self) -> Vec<CasCapture> {
        self.state.lock().expect("cas state").captures.clone()
    }

    pub fn hits(&self) -> usize {
        self.state.lock().expect("cas state").captures.len()
    }

    /// The file entries of every shard registration the CAS accepted, in
    /// arrival order. A registration whose answer is held is among them.
    pub fn registered_files(&self) -> Vec<ShardFile> {
        self.captures()
            .iter()
            .filter(|capture| capture.path.ends_with("/shards") && capture.status == 200)
            .filter_map(|capture| capture.body.as_deref())
            .flat_map(shard_files)
            .collect()
    }

    /// Forget the captures so far; the route table and the files the CAS
    /// has registered are unchanged.
    pub fn clear(&self) {
        self.state.lock().expect("cas state").captures.clear();
    }
}

impl Drop for MockCas {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            // A blocking shutdown is refused inside a test runtime; wind down in the background.
            runtime.shutdown_background();
        }
    }
}

/// One keep-alive connection: request heads and bodies in a loop until the
/// peer closes or asks to.
async fn serve(mut socket: TcpStream, state: Arc<Mutex<CasState>>) -> std::io::Result<()> {
    let mut buffer: Vec<u8> = Vec::with_capacity(64 * 1024);
    loop {
        let head_end = loop {
            if let Some(position) = find(&buffer, b"\r\n\r\n") {
                break position;
            }
            if !read_more(&mut socket, &mut buffer).await? {
                // The peer closed between requests: the keep-alive ended.
                return Ok(());
            }
        };
        let head = String::from_utf8_lossy(&buffer[..head_end]).into_owned();
        let rest = buffer[head_end + 4..].to_vec();
        let mut lines = head.split("\r\n");
        let mut request_line = lines.next().unwrap_or_default().split_whitespace();
        let method = request_line.next().unwrap_or_default().to_string();
        let path = request_line.next().unwrap_or_default().to_string();
        let headers: Vec<(String, String)> = lines
            .filter_map(|line| line.split_once(':'))
            .map(|(key, value)| (key.trim().to_string(), value.trim().to_string()))
            .collect();
        let header = |name: &str| {
            headers
                .iter()
                .find(|(key, _)| key.eq_ignore_ascii_case(name))
                .map(|(_, value)| value.as_str())
        };
        let content_length: usize = header("content-length")
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let chunked = header("transfer-encoding")
            .is_some_and(|value| value.to_ascii_lowercase().contains("chunked"));
        let close_after =
            header("connection").is_some_and(|value| value.eq_ignore_ascii_case("close"));
        if header("expect").is_some_and(|value| value.eq_ignore_ascii_case("100-continue")) {
            socket.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
        }

        // The whole body is read first: hf-xet reads an early answer as a
        // connection error. Only a shard body and a grant request are kept;
        // any other is counted as it arrives, so a 64 MiB xorb is never held
        // in memory here.
        let is_shard = path.ends_with("/shards");
        let is_reconstruction = method == "GET" && path.starts_with(RECONSTRUCTION_PREFIX);
        let is_grant_request = method == "POST" && path.starts_with(GRANT_REQUEST_PREFIX);
        let is_xorb = (method == "PUT" && path.starts_with(GRANT_UPLOAD_PREFIX))
            || (method == "POST" && path.starts_with("/v1/xorbs/"));
        let kept = is_shard || is_grant_request;
        let (body_len, kept_body, leftover) = if chunked {
            let (body, leftover) = read_chunked(&mut socket, rest).await?;
            (body.len(), kept.then_some(body), leftover)
        } else if kept || rest.len() >= content_length {
            let mut rest = rest;
            while rest.len() < content_length {
                if !read_more(&mut socket, &mut rest).await? {
                    return Err(std::io::Error::other("eof in body"));
                }
            }
            let leftover = rest.split_off(content_length);
            (content_length, kept.then_some(rest), leftover)
        } else {
            discard(&mut socket, content_length - rest.len()).await?;
            (content_length, None, Vec::new())
        };
        buffer = leftover;

        let (status, content_type, answer): (u16, &str, Vec<u8>) = {
            let mut state = state.lock().expect("cas state");
            let refused = state
                .refused_bearer
                .as_deref()
                .is_some_and(|bearer| header("authorization") == Some(bearer));
            let v2_shards = state.v2_shards;
            let json = "application/json";
            match (method.as_str(), path.as_str()) {
                _ if refused => (401, json, br#"{"error":"unauthorized"}"#.to_vec()),
                ("GET", p) if p.starts_with("/v1/chunks/") => {
                    (404, json, br#"{"error":"no global dedup"}"#.to_vec())
                }
                ("GET", p) if p.starts_with(RECONSTRUCTION_PREFIX) => {
                    let segment = &p[RECONSTRUCTION_PREFIX.len()..];
                    let status = if is_xet_hash(segment) {
                        let held = state.registered.contains(segment);
                        state.reconstruction_script.pop_front().unwrap_or(if held {
                            200
                        } else {
                            404
                        })
                    } else {
                        state.reconstruction_route_script.pop_front().unwrap_or(400)
                    };
                    match status {
                        200 => (
                            200,
                            json,
                            br#"{"offset_into_first_range":0,"terms":[],"fetch_info":{}}"#.to_vec(),
                        ),
                        404 => (404, "text/plain", b"not found".to_vec()),
                        other => (other, "text/plain", Vec::new()),
                    }
                }
                ("POST", p) if p.starts_with(GRANT_REQUEST_PREFIX) => match state.grants.as_mut() {
                    None => (404, json, br#"{"error":"grants unavailable"}"#.to_vec()),
                    Some(grants) => grants.issue(&p[GRANT_REQUEST_PREFIX.len()..]),
                },
                ("PUT", p) if p.starts_with(GRANT_UPLOAD_PREFIX) => {
                    let grant = state
                        .grants
                        .as_mut()
                        .and_then(|grants| grants.issued.get_mut(&p[GRANT_UPLOAD_PREFIX.len()..]));
                    match grant {
                        Some(grant) => {
                            grant.uploaded = true;
                            (200, json, Vec::new())
                        }
                        None => (403, json, br#"{"error":"no such grant"}"#.to_vec()),
                    }
                }
                ("POST", p) if p.starts_with(GRANT_COMMIT_PREFIX) => {
                    let committed = state
                        .grants
                        .as_mut()
                        .is_some_and(|grants| grants.commit(&p[GRANT_COMMIT_PREFIX.len()..]));
                    if committed {
                        (200, json, b"{}".to_vec())
                    } else {
                        (
                            404,
                            json,
                            br#"{"error":"no upload for the grant"}"#.to_vec(),
                        )
                    }
                }
                ("POST", p) if p.starts_with("/v1/xorbs/") => {
                    (200, json, br#"{"was_inserted":true}"#.to_vec())
                }
                ("POST", "/v2/shards") if v2_shards => (
                    200,
                    "application/x-ndjson",
                    concat!(
                        "{\"type\":\"validating\",\"verified\":0,\"total\":1}\n",
                        "{\"type\":\"validating\",\"verified\":1,\"total\":1}\n",
                        "{\"type\":\"committing\",\"stage\":\"uploading\"}\n",
                        "{\"type\":\"committing\",\"stage\":\"syncing\"}\n",
                        "{\"type\":\"result\"}\n"
                    )
                    .as_bytes()
                    .to_vec(),
                ),
                ("POST", "/v2/shards") => (404, json, br#"{"error":"no v2"}"#.to_vec()),
                ("POST", "/v1/shards") => (200, json, br#"{"result":1}"#.to_vec()),
                ("POST", "/v1/telemetry") => (200, json, b"{}".to_vec()),
                _ => (404, json, br#"{"error":"unknown route"}"#.to_vec()),
            }
        };
        {
            let mut state = state.lock().expect("cas state");
            if is_shard && status == 200 {
                let files = kept_body.as_deref().map(shard_files).unwrap_or_default();
                state
                    .registered
                    .extend(files.into_iter().map(|file| file.xet_hash));
            }
            state.captures.push(CasCapture {
                method,
                path,
                headers,
                body_len,
                body: kept_body,
                status,
            });
        }

        // A hold sits outside the state lock and after the capture: the test
        // sees the request while its answer is withheld.
        let held = if is_reconstruction || (status == 200 && (is_shard || is_xorb)) {
            let state = state.lock().expect("cas state");
            let hold = if is_reconstruction {
                state.reconstruction_hold.as_ref()
            } else if is_shard {
                state.shard_hold.as_ref()
            } else {
                state.xorb_hold.as_ref()
            };
            hold.map(|hold| {
                hold.arrivals.send_modify(|count| *count += 1);
                hold.released.clone()
            })
        } else {
            None
        };
        if let Some(mut released) = held {
            // An `Err` from the wait is the test's handle dropping, which releases the hold too.
            let wait = released.wait_for(|released| *released);
            if is_xorb {
                // Past the backstop the answer is written without a release.
                let _ = tokio::time::timeout(ResponseGate::LEAKED_HOLD_BACKSTOP, wait).await;
            } else {
                let _ = wait.await;
            }
        }
        if is_xorb && status == 200 {
            let observer = {
                let mut state = state.lock().expect("cas state");
                state.xorbs_answered += 1;
                state.xorb_observer.clone()
            };
            if let Some(observer) = observer {
                observer(body_len);
            }
        }

        if status == 0 {
            // A scripted ask that is never answered: the connection closes.
            return Ok(());
        }
        let request_id = if is_reconstruction {
            format!("x-request-id: {RECONSTRUCTION_REQUEST_ID}\r\n")
        } else {
            String::new()
        };
        let head = format!(
            "HTTP/1.1 {status} {}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\n\
             {request_id}Connection: keep-alive\r\n\r\n",
            reason(status),
            answer.len()
        );
        socket.write_all(head.as_bytes()).await?;
        socket.write_all(&answer).await?;
        socket.flush().await?;
        if close_after {
            return Ok(());
        }
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        _ => "Unknown",
    }
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// Read exactly `remaining` bytes of a body and drop them.
async fn discard(socket: &mut TcpStream, mut remaining: usize) -> std::io::Result<()> {
    let mut scratch = vec![0u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(scratch.len());
        let read = socket.read(&mut scratch[..want]).await?;
        if read == 0 {
            return Err(std::io::Error::other("eof in body"));
        }
        remaining -= read;
    }
    Ok(())
}

/// Read once into `buffer`; `false` at end of stream.
async fn read_more(socket: &mut TcpStream, buffer: &mut Vec<u8>) -> std::io::Result<bool> {
    let mut chunk = vec![0u8; 64 * 1024];
    let read = socket.read(&mut chunk).await?;
    if read == 0 {
        return Ok(false);
    }
    buffer.extend_from_slice(&chunk[..read]);
    Ok(true)
}

/// Decode a chunked body whose first bytes are already in `buffer`, reading
/// more as needed; answers the body and the bytes after it.
async fn read_chunked(
    socket: &mut TcpStream,
    mut buffer: Vec<u8>,
) -> std::io::Result<(Vec<u8>, Vec<u8>)> {
    let mut body = Vec::new();
    loop {
        let line_end = loop {
            if let Some(position) = find(&buffer, b"\r\n") {
                break position;
            }
            if !read_more(socket, &mut buffer).await? {
                return Err(std::io::Error::other("eof in chunk size"));
            }
        };
        let size_line = String::from_utf8_lossy(&buffer[..line_end]).into_owned();
        let size_hex = size_line.split(';').next().unwrap_or_default().trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| std::io::Error::other("bad chunk size"))?;
        buffer.drain(..line_end + 2);
        if size == 0 {
            // Trailers run until the empty line.
            loop {
                match find(&buffer, b"\r\n") {
                    Some(0) => {
                        buffer.drain(..2);
                        return Ok((body, buffer));
                    }
                    Some(position) => {
                        buffer.drain(..position + 2);
                    }
                    None => {
                        if !read_more(socket, &mut buffer).await? {
                            return Err(std::io::Error::other("eof in trailers"));
                        }
                    }
                }
            }
        }
        while buffer.len() < size + 2 {
            if !read_more(socket, &mut buffer).await? {
                return Err(std::io::Error::other("eof in chunk data"));
            }
        }
        body.extend_from_slice(&buffer[..size]);
        buffer.drain(..size + 2);
    }
}
