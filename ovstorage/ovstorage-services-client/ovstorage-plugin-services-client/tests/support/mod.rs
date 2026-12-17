// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Loopback Storage API and notification fakes driven through the real layer.
//!
//! Lives under `tests/support/` (a subdirectory `mod.rs`) so cargo does not
//! compile it as its own integration-test target; test files opt in with
//! `mod support;`.
//!
//! [`FakeNotifications`] models the service's non-durable feed the way its
//! contract describes it: a reconnect token names a queue. A subscription that
//! presents no token gets a new queue, and every frame it receives carries that
//! queue's token; one that presents a valid token attaches to the same queue.
//! A queue holds its events while no subscription is attached, and hands each
//! event to exactly one attached subscription, in turn. An event handed to a
//! stream the client never reads is gone. The fake records each subscription's
//! bearer, presented token and whether the client closed it, and can revoke a
//! bearer, refuse every reconnect token, fail a bearer's next opens, or hold a
//! bearer's next open until the test releases it.

// Each integration-test binary that opts in with `mod support;` uses a
// different subset of this shared fixture.
#![allow(dead_code)]

use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use futures::Stream;
use ovstorage_plugin::oauth_secret_store::oauth_bundle;
use ovstorage_plugin::{
    BackendFactory, ChangeEvent, ChangeKind, ChangeStream, ConfigValue, ConnectionAuthState,
    ConnectionKey, ConnectionRequest, Layer, LayerConnectionRequest, LayerHandle, Request,
    SecretBundle, SecretBytes, SecretValue, UpdateConnectionCredentialsRequest,
    WatchDirectoryOptions, WatchDirectoryRequest,
};
use ovstorage_plugin_services_client::config;
use ovstorage_plugin_services_client::layer::OmniverseStorageLayerFactory;
use ovstorage_services_protos::google::protobuf::{Struct, Value, value::Kind};
use ovstorage_services_protos::nvidia::omniverse::notifications::consumer::v1beta as notif;
use ovstorage_services_protos::nvidia::omniverse::storage::{
    capabilities::v1alpha as cap, filefolder::v1alpha as ff, fileobject::v1alpha as fo,
    versioning::v1alpha as ver,
};
use ovstorage_test_log::ProcessLogs;
use tokio::sync::{Notify, mpsc};
use tokio::time::timeout;
use tokio_stream::wrappers::TcpListenerStream;
use tonic::{Request as GrpcRequest, Response, Status, metadata::MetadataMap};

/// The one root every fake deployment publishes.
pub const ROOT: &str = "omni://direct/root/";
pub const DEADLINE: Duration = Duration::from_secs(5);
pub const OVERFLOW_MESSAGE: &str =
    "upstream connect error or disconnect/reset before headers. reset reason: overflow";
const RECONNECT_TOKEN_PREFIX: &str = "fixture-queue-";
/// The `InvalidArgument` text RC answers a deep-prefix directory filter with.
pub const RC_GREEDY_REFUSAL: &str =
    "FilterType.STARTS_WITH_GREEDY is not allowed for storage directory events";

/// Every event the process emits from the first call on, bridge threads and
/// Tokio workers included. The capture lasts the whole run: concurrently
/// running tests share it and select their own lines, and none is ever
/// cleared, which would race them.
pub fn captured_events() -> &'static ProcessLogs {
    static EVENTS: OnceLock<ProcessLogs> = OnceLock::new();
    EVENTS.get_or_init(ProcessLogs::start)
}

/// Panic if any captured line names one of `secrets`.
pub fn assert_no_line_contains(secrets: &[&str]) {
    for line in captured_events().lines() {
        for secret in secrets {
            assert!(!line.contains(secret), "{secret} leaked: {line}");
        }
    }
}

pub fn authorization<T>(request: &GrpcRequest<T>) -> Option<String> {
    request
        .metadata()
        .get("authorization")
        .map(|value| value.to_str().expect("authorization is ASCII").to_owned())
}

pub fn bearer(token: &str) -> Option<String> {
    Some(format!("Bearer {token}"))
}

#[derive(Clone, Default)]
pub struct FakeCapabilities {
    pub bearers: Arc<Mutex<Vec<Option<String>>>>,
    pub route_bearers: Arc<Mutex<Vec<Option<String>>>>,
    /// Every listing call, `ListTopLevelAddresses` or `ListRoutes`, in the
    /// order it arrived.
    pub listing_calls: Arc<Mutex<Vec<&'static str>>>,
    /// None publishes the standard fixture root; Some can publish an empty browse list.
    pub top_level_addresses: Arc<Mutex<Option<Vec<String>>>>,
    pub routes: Arc<Mutex<Vec<String>>>,
    pub routes_error: Arc<Mutex<Option<Status>>>,
    held_routes: Arc<Mutex<Option<(usize, HeldOpen)>>>,
    /// ListRoutes calls numbered this or later never answer.
    stalled_routes_from: Arc<Mutex<Option<usize>>>,
}

impl FakeCapabilities {
    /// Hold the numbered ListRoutes call until the test releases it.
    pub fn hold_routes_call(&self, call: usize) -> HeldOpen {
        let held = HeldOpen {
            arrived: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        assert!(
            self.held_routes
                .lock()
                .unwrap()
                .replace((call, held.clone()))
                .is_none()
        );
        held
    }

    /// Never answer the numbered ListRoutes call or any later one. An add
    /// makes one call, in validation (its root listing reuses that answer),
    /// so stalling from the second keeps a root watcher's own snapshot from
    /// probing the roots while a test counts the add's probes.
    pub fn stall_routes_from(&self, call: usize) {
        *self.stalled_routes_from.lock().unwrap() = Some(call);
    }
}

#[tonic::async_trait]
impl cap::capabilities_service_server::CapabilitiesService for FakeCapabilities {
    async fn list_top_level_addresses(
        &self,
        request: GrpcRequest<cap::ListTopLevelAddressesRequest>,
    ) -> Result<Response<cap::ListTopLevelAddressesResponse>, Status> {
        self.bearers.lock().unwrap().push(authorization(&request));
        self.listing_calls
            .lock()
            .unwrap()
            .push("ListTopLevelAddresses");
        Ok(Response::new(cap::ListTopLevelAddressesResponse {
            items: self
                .top_level_addresses
                .lock()
                .unwrap()
                .clone()
                .unwrap_or_else(|| vec![ROOT.into()])
                .into_iter()
                .map(|top_level_address| cap::TopLevelAddressEntry { top_level_address })
                .collect(),
        }))
    }

    async fn list_routes(
        &self,
        request: GrpcRequest<cap::ListRoutesRequest>,
    ) -> Result<Response<cap::ListRoutesResponse>, Status> {
        let call = {
            let mut bearers = self.route_bearers.lock().unwrap();
            bearers.push(authorization(&request));
            bearers.len()
        };
        self.listing_calls.lock().unwrap().push("ListRoutes");
        let held = {
            let mut held = self.held_routes.lock().unwrap();
            if held.as_ref().is_some_and(|(number, _)| *number == call) {
                held.take().map(|(_, held)| held)
            } else {
                None
            }
        };
        if let Some(held) = held {
            held.arrived.add_permits(1);
            held.release.acquire().await.unwrap().forget();
        }
        let stalled_from = *self.stalled_routes_from.lock().unwrap();
        if stalled_from.is_some_and(|from| call >= from) {
            std::future::pending::<()>().await;
        }
        if let Some(error) = self.routes_error.lock().unwrap().clone() {
            return Err(error);
        }
        Ok(Response::new(cap::ListRoutesResponse {
            items: self
                .routes
                .lock()
                .unwrap()
                .iter()
                .map(|pattern| cap::Route {
                    route_type: Some(cap::route::RouteType::WildcardPattern(pattern.clone())),
                })
                .collect(),
        }))
    }

    async fn list_services(
        &self,
        _request: GrpcRequest<cap::ListServicesRequest>,
    ) -> Result<Response<cap::ListServicesResponse>, Status> {
        Ok(Response::new(cap::ListServicesResponse::default()))
    }
}

pub async fn spawn_capabilities_server() -> (String, FakeCapabilities) {
    let service = FakeCapabilities::default();
    let observations = service.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(cap::capabilities_service_server::CapabilitiesServiceServer::new(service))
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .expect("capabilities server");
    });
    (authority, observations)
}

/// Object versions and observations copied atomically by [`FakeStorageObjects::snapshot`].
#[derive(Clone, Debug)]
pub struct FakeStorageObjectsState {
    pub stat_identity: String,
    model: Option<HashMap<String, (String, Vec<u8>)>>,
    versions: HashMap<String, Vec<u8>>,
    generation: usize,
    redirected: bool,
    /// The identity served by address reads and the only accepted pin for identity reads.
    pub read_identity: String,
    pub origin_url: String,
    pub identity_origin_url: Option<String>,
    pub identity_read_error: Option<tonic::Code>,
    /// `ReadFromAddress` fails with this code on the frame after its `ResourceInfo`.
    pub read_from_address_error_after_metadata: Option<tonic::Code>,
    read_stream_failures: VecDeque<(MetadataMap, Status)>,
    /// The stateful fixture's `ReadFromAddress` names no `resource_identity`.
    pub omit_identity: bool,
    pub size: u64,
    pub stat_calls: usize,
    /// The `resource_address` of every `Stat`, in call order.
    pub stat_addresses: Vec<String>,
    /// What `ListStat` answers for any folder, in one frame; `None` leaves
    /// it unimplemented.
    pub listing: Option<Vec<ff::ListItem>>,
    /// The folder URI of every `ListStat`, in call order.
    pub list_stat_folders: Vec<String>,
    pub enumerate_versions_calls: usize,
    listing_replies: VecDeque<ListingReply>,
    pub read_from_address_calls: usize,
    shed_remaining: usize,
    shed_pushback_ms: Option<i64>,
    pub write_calls: usize,
    pub delete_calls: usize,
    pub create_folder_calls: usize,
    pub read_calls: usize,
    pub read_identities: Vec<String>,
}

/// Script where an overload status arrives on a directory or version listing.
#[derive(Clone, Copy, Debug)]
pub enum ListingReply {
    RefuseOpen,
    RefuseFirstFrame,
    Entry,
    EntryThenRefusal,
}

type GrpcStream<T> = futures::stream::BoxStream<'static, Result<T, Status>>;

impl ListingReply {
    fn respond<T: Send + 'static>(self, entry_frame: T) -> Result<Response<GrpcStream<T>>, Status> {
        let mut status = Status::unavailable(OVERFLOW_MESSAGE);
        status
            .metadata_mut()
            .insert("grpc-retry-pushback-ms", 0.into());
        let frames = match self {
            Self::RefuseOpen => return Err(status),
            Self::RefuseFirstFrame => vec![Err(status)],
            Self::Entry => vec![Ok(entry_frame)],
            Self::EntryThenRefusal => vec![Ok(entry_frame), Err(status)],
        };
        Ok(Response::new(Box::pin(tokio_stream::iter(frames))))
    }
}

/// A capability probe the fake answers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Probe {
    FolderMode,
    OptimisticLocking,
}

/// What a scripted probe does for one root.
#[derive(Clone, Copy, Debug)]
pub enum ProbeAnswer {
    /// Never answers.
    Stall,
    /// `GetFolderMode` reports this mode.
    FolderMode(ff::FolderMode),
    /// `GetOptimisticLockingSupport` reports this support for both writes
    /// and deletes.
    IfMatch(bool),
}

/// Decides each probe's answer from the probe and the root address it names.
pub type ProbeScript = Arc<dyn Fn(Probe, &str) -> ProbeAnswer + Send + Sync>;

/// A Storage API object service whose stat and read identities can change independently.
#[derive(Clone)]
pub struct FakeStorageObjects {
    state: Arc<Mutex<FakeStorageObjectsState>>,
    /// When set, every capability probe waits the delay and then does what
    /// the script says. When unset, folder mode is denied and optimistic
    /// locking is unimplemented.
    probe_script: Arc<Mutex<Option<(Duration, ProbeScript)>>>,
    probes: ProbeGauge,
    folder_mode_probes: ProbeGauge,
}

/// Counts capability probes: how many arrived, and the most in flight at once.
#[derive(Clone, Default)]
pub struct ProbeGauge {
    calls: Arc<AtomicUsize>,
    in_flight: Arc<AtomicUsize>,
    peak: Arc<AtomicUsize>,
}

impl ProbeGauge {
    pub fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    pub fn peak_in_flight(&self) -> usize {
        self.peak.load(Ordering::SeqCst)
    }

    fn enter(&self) -> InFlightProbe {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let now = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        self.peak.fetch_max(now, Ordering::SeqCst);
        InFlightProbe(self.in_flight.clone())
    }
}

/// One probe in flight; leaves the gauge on drop, so a probe the client
/// abandons is counted out too.
struct InFlightProbe(Arc<AtomicUsize>);

impl Drop for InFlightProbe {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl FakeStorageObjects {
    pub fn new(
        stat_identity: impl Into<String>,
        read_identity: impl Into<String>,
        origin_url: impl Into<String>,
        size: u64,
    ) -> Self {
        Self {
            state: Arc::new(Mutex::new(FakeStorageObjectsState {
                model: None,
                versions: HashMap::new(),
                generation: 0,
                redirected: true,
                stat_identity: stat_identity.into(),
                read_identity: read_identity.into(),
                origin_url: origin_url.into(),
                identity_origin_url: None,
                identity_read_error: None,
                read_from_address_error_after_metadata: None,
                read_stream_failures: VecDeque::new(),
                omit_identity: false,
                size,
                stat_calls: 0,
                stat_addresses: Vec::new(),
                listing: None,
                list_stat_folders: Vec::new(),
                enumerate_versions_calls: 0,
                listing_replies: VecDeque::new(),
                read_from_address_calls: 0,
                shed_remaining: 0,
                shed_pushback_ms: None,
                write_calls: 0,
                delete_calls: 0,
                create_folder_calls: 0,
                read_calls: 0,
                read_identities: Vec::new(),
            })),
            probe_script: Arc::default(),
            probes: ProbeGauge::default(),
            folder_mode_probes: ProbeGauge::default(),
        }
    }

    /// Stateful wire fixture for identity sweeps; legacy scripted fixtures stay independent.
    /// Wire shapes: ovstorage-services-protos/proto/storage-api/nvidia/omniverse/storage/
    /// fileobject/v1alpha/fileobject_service.proto (`ReadResponse`,
    /// `ReadFromAddressResponse`, `Write`, `Copy`, `Move`, `Delete`).
    /// Byte identity: the adjacent fileobject.proto's `ResourceIdentity` and
    /// `ResourceInfo`. Every Storage API write creates a new immutable version,
    /// so old versions stay readable by identity after address replacement;
    /// client strength mapping: src/convert.rs::etag_strength.
    pub fn identity_fixture(redirected: bool) -> Self {
        let fixture = Self::new("", "", "", 0);
        {
            let mut state = fixture.state.lock().unwrap();
            state.model = Some(HashMap::new());
            state.redirected = redirected;
        }
        fixture
    }

    /// Resolve an identity URL at the HTTP origin, independently of address lookup.
    pub fn identity_bytes(&self, identity: &str) -> Option<Vec<u8>> {
        self.state.lock().unwrap().versions.get(identity).cloned()
    }

    pub fn set_origin_url(&self, url: String) {
        self.state.lock().unwrap().origin_url = url;
    }

    /// Answer every capability probe after `delay` with what `script` says
    /// for its probe and root address.
    pub fn script_probes(
        &self,
        delay: Duration,
        script: impl Fn(Probe, &str) -> ProbeAnswer + Send + Sync + 'static,
    ) {
        *self.probe_script.lock().unwrap() = Some((delay, Arc::new(script)));
    }

    /// The capability probes this service has answered or is answering.
    pub fn probes(&self) -> &ProbeGauge {
        &self.probes
    }

    /// The `GetFolderMode` probes among [`Self::probes`].
    pub fn folder_mode_probes(&self) -> &ProbeGauge {
        &self.folder_mode_probes
    }

    /// Run one scripted probe of `address`, or return `None` when probes are
    /// not scripted.
    async fn scripted_probe(&self, probe: Probe, address: &str) -> Option<ProbeAnswer> {
        let (delay, answer) = {
            let script = self.probe_script.lock().unwrap();
            let (delay, script) = script.as_ref()?;
            (*delay, script(probe, address))
        };
        let _in_flight = self.probes.enter();
        let _folder_mode = (probe == Probe::FolderMode).then(|| self.folder_mode_probes.enter());
        if matches!(answer, ProbeAnswer::Stall) {
            std::future::pending::<()>().await;
        }
        tokio::time::sleep(delay).await;
        Some(answer)
    }

    pub fn set_stat_identity(&self, identity: impl Into<String>) {
        self.state.lock().unwrap().stat_identity = identity.into();
    }

    pub fn set_read_identity(&self, identity: impl Into<String>) {
        self.state.lock().unwrap().read_identity = identity.into();
    }

    pub fn set_identity_origin_url(&self, url: impl Into<String>) {
        self.state.lock().unwrap().identity_origin_url = Some(url.into());
    }

    pub fn set_identity_read_error(&self, code: tonic::Code) {
        self.state.lock().unwrap().identity_read_error = Some(code);
    }

    /// Fail every `ReadFromAddress` stream right after its metadata frame.
    pub fn set_read_from_address_error_after_metadata(&self, code: tonic::Code) {
        self.state
            .lock()
            .unwrap()
            .read_from_address_error_after_metadata = Some(code);
    }

    /// Send initial response headers and then fail on the first stream poll.
    pub fn fail_next_read_stream(&self, headers: MetadataMap, status: Status) {
        self.state
            .lock()
            .unwrap()
            .read_stream_failures
            .push_back((headers, status));
    }

    /// Make the stateful fixture's `ReadFromAddress` answer without an identity.
    pub fn set_omit_identity(&self, omit: bool) {
        self.state.lock().unwrap().omit_identity = omit;
    }

    pub fn set_listing(&self, entries: Vec<ff::ListItem>) {
        self.state.lock().unwrap().listing = Some(entries);
    }

    pub fn script_listings(&self, replies: impl IntoIterator<Item = ListingReply>) {
        self.state.lock().unwrap().listing_replies = replies.into_iter().collect();
    }

    pub fn shed_next(&self, count: usize) {
        let mut state = self.state.lock().unwrap();
        state.shed_remaining = count;
        state.shed_pushback_ms = None;
    }

    pub fn shed_next_with_pushback(&self, count: usize, pushback_ms: i64) {
        let mut state = self.state.lock().unwrap();
        state.shed_remaining = count;
        state.shed_pushback_ms = Some(pushback_ms);
    }

    pub fn snapshot(&self) -> FakeStorageObjectsState {
        self.state.lock().unwrap().clone()
    }
}

fn model_info(identity: &str, bytes: &[u8]) -> fo::ResourceInfo {
    fo::ResourceInfo {
        resource_identity: Some(fo::ResourceIdentity {
            encoded_identity: identity.into(),
        }),
        metadata: Some(fo::Metadata {
            data_object_size: Some(bytes.len() as u64),
            last_modified_timestamp: None,
        }),
    }
}

impl FakeStorageObjectsState {
    fn shed(&mut self) -> Option<Status> {
        if self.shed_remaining == 0 {
            return None;
        }
        if self.shed_remaining != usize::MAX {
            self.shed_remaining -= 1;
        }
        let mut status = Status::unavailable(OVERFLOW_MESSAGE);
        if let Some(ms) = self.shed_pushback_ms {
            status
                .metadata_mut()
                .insert("grpc-retry-pushback-ms", ms.into());
        }
        Some(status)
    }

    fn put(&mut self, address: String, bytes: Vec<u8>) -> fo::ResourceInfo {
        self.generation += 1;
        let identity = format!("version-{}", self.generation);
        let info = model_info(&identity, &bytes);
        self.versions.insert(identity.clone(), bytes.clone());
        self.model
            .as_mut()
            .expect("stateful fixture")
            .insert(address, (identity, bytes));
        info
    }
}

#[tonic::async_trait]
impl fo::file_object_service_server::FileObjectService for FakeStorageObjects {
    type EnumerateStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::EnumerateResponse, Status>> + Send>>;
    type ReadStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::ReadResponse, Status>> + Send>>;
    type ReadFromAddressStream = Pin<
        Box<dyn Stream<Item = std::result::Result<fo::ReadFromAddressResponse, Status>> + Send>,
    >;
    type WriteStream =
        Pin<Box<dyn Stream<Item = std::result::Result<fo::WriteResponse, Status>> + Send>>;

    async fn enumerate(
        &self,
        _req: GrpcRequest<fo::EnumerateRequest>,
    ) -> std::result::Result<Response<Self::EnumerateStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn stat(
        &self,
        req: GrpcRequest<fo::StatRequest>,
    ) -> Result<Response<fo::StatResponse>, Status> {
        let mut state = self.state.lock().unwrap();
        state.stat_calls += 1;
        let address = req.into_inner().resource_address;
        state.stat_addresses.push(address.clone());
        if let Some(status) = state.shed() {
            return Err(status);
        }
        if let Some(model) = &state.model {
            let (identity, bytes) = model
                .get(&address)
                .ok_or_else(|| Status::not_found("missing object"))?;
            return Ok(Response::new(fo::StatResponse {
                resource_info: Some(model_info(identity, bytes)),
            }));
        }
        Ok(Response::new(fo::StatResponse {
            resource_info: Some(fo::ResourceInfo {
                resource_identity: Some(fo::ResourceIdentity {
                    encoded_identity: state.stat_identity.clone(),
                }),
                metadata: Some(fo::Metadata {
                    data_object_size: Some(state.size),
                    last_modified_timestamp: None,
                }),
            }),
        }))
    }

    async fn read(
        &self,
        req: GrpcRequest<fo::ReadRequest>,
    ) -> Result<Response<Self::ReadStream>, Status> {
        let mut state = self.state.lock().unwrap();
        state.read_calls += 1;
        let identity = req
            .into_inner()
            .resource_identity
            .map(|identity| identity.encoded_identity)
            .unwrap_or_default();
        state.read_identities.push(identity.clone());
        if state.model.is_some() {
            let bytes = state
                .versions
                .get(&identity)
                .ok_or_else(|| Status::not_found("unknown identity"))?;
            let body = if state.redirected {
                fo::read_response::ReplyType::Redirect(fo::Redirect {
                    redirect_target_url: format!("{}/{}", state.origin_url, identity),
                    ..Default::default()
                })
            } else {
                fo::read_response::ReplyType::Chunk(fo::Chunk {
                    chunk: bytes.clone().into(),
                })
            };
            let frames = [
                fo::ReadResponse {
                    reply_type: Some(fo::read_response::ReplyType::Metadata(
                        model_info(&identity, bytes).metadata.unwrap(),
                    )),
                },
                fo::ReadResponse {
                    reply_type: Some(body),
                },
            ];
            return Ok(Response::new(Box::pin(futures::stream::iter(
                frames.map(Ok),
            ))));
        }
        if let Some(code) = state.identity_read_error {
            return Err(Status::new(code, "identity read rejected"));
        }
        if identity != state.read_identity {
            return Err(Status::failed_precondition(
                "identity does not name the redirected bytes",
            ));
        }
        let frames = [
            fo::ReadResponse {
                reply_type: Some(fo::read_response::ReplyType::Metadata(fo::Metadata {
                    data_object_size: Some(state.size),
                    last_modified_timestamp: None,
                })),
            },
            fo::ReadResponse {
                reply_type: Some(fo::read_response::ReplyType::Redirect(fo::Redirect {
                    redirect_target_url: state
                        .identity_origin_url
                        .as_ref()
                        .unwrap_or(&state.origin_url)
                        .clone(),
                    ..Default::default()
                })),
            },
        ];
        Ok(Response::new(Box::pin(futures::stream::iter(
            frames.map(Ok),
        ))))
    }

    async fn read_from_address(
        &self,
        req: GrpcRequest<fo::ReadFromAddressRequest>,
    ) -> Result<Response<Self::ReadFromAddressStream>, Status> {
        let mut state = self.state.lock().unwrap();
        state.read_from_address_calls += 1;
        if let Some((headers, status)) = state.read_stream_failures.pop_front() {
            let stream: Self::ReadFromAddressStream = Box::pin(tokio_stream::once(Err(status)));
            return Ok(Response::from_parts(headers, stream, Default::default()));
        }
        if let Some(status) = state.shed() {
            return Err(status);
        }
        if let Some(model) = &state.model {
            let address = req.into_inner().resource_address;
            let (identity, bytes) = model
                .get(&address)
                .ok_or_else(|| Status::not_found("missing object"))?;
            let body = if state.redirected {
                fo::read_from_address_response::ReplyType::Redirect(fo::Redirect {
                    redirect_target_url: format!("{}/{}", state.origin_url, identity),
                    ..Default::default()
                })
            } else {
                fo::read_from_address_response::ReplyType::Chunk(fo::Chunk {
                    chunk: bytes.clone().into(),
                })
            };
            let mut info = model_info(identity, bytes);
            if state.omit_identity {
                info.resource_identity = None;
            }
            let mut frames = vec![
                Ok(fo::ReadFromAddressResponse {
                    reply_type: Some(fo::read_from_address_response::ReplyType::ResourceInfo(
                        info,
                    )),
                }),
                Ok(fo::ReadFromAddressResponse {
                    reply_type: Some(body),
                }),
            ];
            if let Some(code) = state.read_from_address_error_after_metadata {
                frames[1] = Err(Status::new(code, "stream failed after the metadata frame"));
            }
            return Ok(Response::new(Box::pin(futures::stream::iter(frames))));
        }

        let mut frames = vec![
            Ok(fo::ReadFromAddressResponse {
                reply_type: Some(fo::read_from_address_response::ReplyType::ResourceInfo(
                    fo::ResourceInfo {
                        resource_identity: Some(fo::ResourceIdentity {
                            encoded_identity: state.read_identity.clone(),
                        }),
                        metadata: Some(fo::Metadata {
                            data_object_size: Some(state.size),
                            last_modified_timestamp: None,
                        }),
                    },
                )),
            }),
            Ok(fo::ReadFromAddressResponse {
                reply_type: Some(fo::read_from_address_response::ReplyType::Redirect(
                    fo::Redirect {
                        redirect_target_url: state.origin_url.clone(),
                        ..Default::default()
                    },
                )),
            }),
        ];
        if let Some(code) = state.read_from_address_error_after_metadata {
            frames[1] = Err(Status::new(code, "stream failed after the metadata frame"));
        }
        Ok(Response::new(Box::pin(futures::stream::iter(frames))))
    }

    async fn fetch_write_type_info(
        &self,
        _req: GrpcRequest<fo::FetchWriteTypeInfoRequest>,
    ) -> std::result::Result<Response<fo::FetchWriteTypeInfoResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn write(
        &self,
        req: GrpcRequest<tonic::Streaming<fo::WriteRequest>>,
    ) -> std::result::Result<Response<Self::WriteStream>, Status> {
        {
            let mut state = self.state.lock().unwrap();
            state.write_calls += 1;
            if let Some(status) = state.shed() {
                return Err(status);
            }
        }
        let mut inbound = req.into_inner();
        let first = inbound
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("missing params"))?;
        let Some(fo::write_request::WriteRequestType::Params(params)) = first.write_request_type
        else {
            return Err(Status::invalid_argument("expected params"));
        };
        let mut bytes = Vec::new();
        while let Some(frame) = inbound.message().await? {
            if let Some(fo::write_request::WriteRequestType::Chunk(chunk)) =
                frame.write_request_type
            {
                bytes.extend(chunk.chunk);
            }
        }
        let mut state = self.state.lock().unwrap();
        if state.model.is_none() {
            return Err(Status::unimplemented("unused"));
        }
        let info = state.put(params.destination_resource_address, bytes);
        let frame = fo::WriteResponse {
            write_response_type: Some(fo::write_response::WriteResponseType::ResourceInfo(info)),
        };
        Ok(Response::new(Box::pin(futures::stream::iter([Ok(frame)]))))
    }

    async fn complete_redirect_upload(
        &self,
        _req: GrpcRequest<fo::CompleteRedirectUploadRequest>,
    ) -> std::result::Result<Response<fo::CompleteRedirectUploadResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn upload_part(
        &self,
        _req: GrpcRequest<fo::UploadPartRequest>,
    ) -> std::result::Result<Response<fo::UploadPartResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn complete_multipart_upload(
        &self,
        _req: GrpcRequest<fo::CompleteMultipartUploadRequest>,
    ) -> std::result::Result<Response<fo::CompleteMultipartUploadResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn abort_multipart_upload(
        &self,
        _req: GrpcRequest<fo::AbortMultipartUploadRequest>,
    ) -> std::result::Result<Response<fo::AbortMultipartUploadResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn delete(
        &self,
        req: GrpcRequest<fo::DeleteRequest>,
    ) -> std::result::Result<Response<fo::DeleteResponse>, Status> {
        let mut state = self.state.lock().unwrap();
        state.delete_calls += 1;
        if let Some(status) = state.shed() {
            return Err(status);
        }
        state
            .model
            .as_mut()
            .ok_or_else(|| Status::unimplemented("unused"))?
            .remove(&req.into_inner().resource_address);
        Ok(Response::new(fo::DeleteResponse {}))
    }

    async fn copy(
        &self,
        req: GrpcRequest<fo::CopyRequest>,
    ) -> std::result::Result<Response<fo::CopyResponse>, Status> {
        let req = req.into_inner();
        let mut state = self.state.lock().unwrap();
        let identity = req
            .source_resource_identity
            .ok_or_else(|| Status::invalid_argument("missing identity"))?;
        let bytes = state
            .model
            .as_ref()
            .ok_or_else(|| Status::unimplemented("unused"))?
            .values()
            .find(|(tag, _)| tag == &identity.encoded_identity)
            .ok_or_else(|| Status::not_found("missing source"))?
            .1
            .clone();
        let info = state.put(req.destination_resource_address, bytes);
        Ok(Response::new(fo::CopyResponse {
            resource_identity: info.resource_identity,
        }))
    }

    async fn r#move(
        &self,
        req: GrpcRequest<fo::MoveRequest>,
    ) -> std::result::Result<Response<fo::MoveResponse>, Status> {
        let req = req.into_inner();
        let mut state = self.state.lock().unwrap();
        let model = state
            .model
            .as_mut()
            .ok_or_else(|| Status::unimplemented("unused"))?;
        let object = model
            .remove(&req.source_resource_address)
            .ok_or_else(|| Status::not_found("missing source"))?;
        let resource_identity = Some(fo::ResourceIdentity {
            encoded_identity: object.0.clone(),
        });
        model.insert(req.destination_resource_address, object);
        Ok(Response::new(fo::MoveResponse { resource_identity }))
    }

    async fn get_optimistic_locking_support(
        &self,
        req: GrpcRequest<fo::GetOptimisticLockingSupportRequest>,
    ) -> std::result::Result<Response<fo::GetOptimisticLockingSupportResponse>, Status> {
        let address = req.into_inner().resource_address;
        match self
            .scripted_probe(Probe::OptimisticLocking, &address)
            .await
        {
            Some(ProbeAnswer::IfMatch(support)) => {
                Ok(Response::new(fo::GetOptimisticLockingSupportResponse {
                    supports_write: support,
                    supports_delete: support,
                    supports_copy: true,
                    supports_move: true,
                }))
            }
            Some(answer) => panic!("GetOptimisticLockingSupport scripted with {answer:?}"),
            None => Err(Status::unimplemented("unused")),
        }
    }
}

/// Folder discovery is denied unless the objects script their probes;
/// `ListStat` answers the objects' configured listing, if any; other folder
/// operations are unused.
pub struct FakeFolders {
    objects: FakeStorageObjects,
}

#[tonic::async_trait]
impl ff::file_folder_service_server::FileFolderService for FakeFolders {
    type ListStream =
        Pin<Box<dyn Stream<Item = std::result::Result<ff::ListResponse, Status>> + Send>>;
    type ListStatStream =
        Pin<Box<dyn Stream<Item = std::result::Result<ff::ListStatResponse, Status>> + Send>>;

    async fn list(
        &self,
        _req: GrpcRequest<ff::ListRequest>,
    ) -> std::result::Result<Response<Self::ListStream>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn list_stat(
        &self,
        req: GrpcRequest<ff::ListStatRequest>,
    ) -> std::result::Result<Response<Self::ListStatStream>, Status> {
        let mut state = self.objects.state.lock().unwrap();
        let folder = req.into_inner().folder.map(|folder| folder.uri);
        state.list_stat_folders.push(folder.unwrap_or_default());
        if let Some(reply) = state.listing_replies.pop_front() {
            return reply.respond(ff::ListStatResponse {
                entries: vec![ff::ListItem {
                    resource_address: format!("{ROOT}object"),
                    ..Default::default()
                }],
                ..Default::default()
            });
        }
        if let Some(status) = state.shed() {
            return Err(status);
        }
        let Some(entries) = state.listing.clone() else {
            return Err(Status::unimplemented("unused"));
        };
        Ok(Response::new(Box::pin(tokio_stream::once(Ok(
            ff::ListStatResponse {
                subfolder_addresses: Vec::new(),
                entries,
            },
        )))))
    }

    async fn create_folder(
        &self,
        _req: GrpcRequest<ff::CreateFolderRequest>,
    ) -> std::result::Result<Response<ff::CreateFolderResponse>, Status> {
        let mut state = self.objects.state.lock().unwrap();
        state.create_folder_calls += 1;
        Err(state
            .shed()
            .unwrap_or_else(|| Status::unimplemented("unused")))
    }

    async fn delete_folder(
        &self,
        _req: GrpcRequest<ff::DeleteFolderRequest>,
    ) -> std::result::Result<Response<ff::DeleteFolderResponse>, Status> {
        Err(Status::unimplemented("unused"))
    }

    async fn get_folder_mode(
        &self,
        req: GrpcRequest<ff::GetFolderModeRequest>,
    ) -> std::result::Result<Response<ff::GetFolderModeResponse>, Status> {
        let address = req
            .into_inner()
            .folder
            .map(|folder| folder.uri)
            .unwrap_or_default();
        match self
            .objects
            .scripted_probe(Probe::FolderMode, &address)
            .await
        {
            Some(ProbeAnswer::FolderMode(mode)) => Ok(Response::new(ff::GetFolderModeResponse {
                folder_mode: mode as i32,
            })),
            Some(answer) => panic!("GetFolderMode scripted with {answer:?}"),
            None => Err(Status::permission_denied("root browsing is not granted")),
        }
    }
}

#[tonic::async_trait]
impl ver::versioning_service_server::VersioningService for FakeStorageObjects {
    type EnumerateVersionsStream = GrpcStream<ver::EnumerateVersionsResponse>;

    async fn enumerate_versions(
        &self,
        req: GrpcRequest<ver::EnumerateVersionsRequest>,
    ) -> Result<Response<Self::EnumerateVersionsStream>, Status> {
        let mut state = self.state.lock().unwrap();
        state.enumerate_versions_calls += 1;
        let reply = state
            .listing_replies
            .pop_front()
            .ok_or_else(|| Status::unimplemented("unused"))?;
        reply.respond(ver::EnumerateVersionsResponse {
            items: vec![ver::VersionInfo {
                resource_address: Some(format!("{}?version=1", req.into_inner().resource_address)),
                ..Default::default()
            }],
            versions_order: ver::VersionsOrder::NewestFirst as i32,
        })
    }
}

/// Serve object reads and root discovery on one loopback Storage API endpoint.
pub async fn deployment_with_objects(objects: FakeStorageObjects) -> HashMap<String, ConfigValue> {
    let capabilities = FakeCapabilities::default();
    *capabilities.top_level_addresses.lock().unwrap() = Some(vec![ROOT.into()]);
    *capabilities.routes.lock().unwrap() = vec![format!("{ROOT}**")];
    deployment_with_capabilities(objects, capabilities).await
}

/// [`deployment_with_objects`] publishing whatever `capabilities` publishes.
pub async fn deployment_with_capabilities(
    objects: FakeStorageObjects,
    capabilities: FakeCapabilities,
) -> HashMap<String, ConfigValue> {
    captured_events();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("grpc://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                cap::capabilities_service_server::CapabilitiesServiceServer::new(capabilities),
            )
            .add_service(
                fo::file_object_service_server::FileObjectServiceServer::new(objects.clone()),
            )
            .add_service(
                ver::versioning_service_server::VersioningServiceServer::new(objects.clone()),
            )
            .add_service(
                ff::file_folder_service_server::FileFolderServiceServer::new(FakeFolders {
                    objects,
                }),
            )
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .expect("storage objects server");
    });
    HashMap::from([("address".into(), ConfigValue::String(address))])
}

/// One accepted `ConsumeNonDurableEvents` stream.
#[derive(Clone)]
pub struct Subscription {
    pub bearer: Option<String>,
    /// The reconnect token the client presented, if any.
    pub reconnect_token: Option<String>,
    /// The token every frame on this stream carries: its queue's.
    pub issued_token: String,
    pub resource_ids: Vec<String>,
    pub filter_types: Vec<i32>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
    server_ended: Arc<AtomicBool>,
}

impl Subscription {
    /// The stream is gone, whoever ended it.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }

    /// The client closed the stream; the fake did not end it.
    pub fn closed_by_client(&self) -> bool {
        self.is_closed() && !self.server_ended.load(Ordering::SeqCst)
    }

    pub async fn wait_closed(&self) {
        timeout(DEADLINE, async {
            loop {
                let notified = self.closed_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                if self.is_closed() {
                    return;
                }
                notified.await;
            }
        })
        .await
        .expect("the subscription closes within five seconds");
    }

    pub fn watches(&self, prefix: &str) -> bool {
        self.resource_ids.iter().any(|id| id == prefix)
    }
}

/// One `ConsumeNonDurableEvents` call, accepted or not.
#[derive(Clone, Debug)]
pub struct OpenAttempt {
    pub bearer: Option<String>,
    pub reconnect_token: Option<String>,
    pub refused_with: Option<tonic::Code>,
}

/// A bearer's next open, held before the fake admits it.
#[derive(Clone)]
pub struct HeldOpen {
    arrived: Arc<tokio::sync::Semaphore>,
    release: Arc<tokio::sync::Semaphore>,
}

impl HeldOpen {
    /// Wait until the held open has reached the fake.
    pub async fn arrived(&self) {
        timeout(DEADLINE, self.arrived.acquire())
            .await
            .expect("the held open arrives within five seconds")
            .unwrap()
            .forget();
    }

    /// Let the held open through.
    pub fn release(&self) {
        self.release.add_permits(1);
    }
}

type FrameSender = mpsc::UnboundedSender<Result<notif::ConsumeNonDurableEventsResponse, Status>>;

struct Consumer {
    subscription: Subscription,
    sender: FrameSender,
}

struct Queue {
    token: String,
    resource_ids: Vec<String>,
    pending: VecDeque<String>,
    consumers: Vec<Consumer>,
    turn: usize,
}

impl Queue {
    fn covers(&self, address: &str) -> bool {
        self.resource_ids
            .iter()
            .any(|prefix| address.starts_with(prefix.as_str()))
    }

    /// Hand every pending event to an attached consumer, one each, in turn.
    fn dispatch(&mut self) {
        while let Some(address) = self.pending.front() {
            self.consumers
                .retain(|consumer| !consumer.sender.is_closed());
            if self.consumers.is_empty() {
                return;
            }
            let at = self.turn % self.consumers.len();
            self.turn += 1;
            let frame = created_frame(address, &self.token);
            if self.consumers[at].sender.send(Ok(frame)).is_ok() {
                self.pending.pop_front();
            }
        }
    }
}

#[derive(Default)]
struct FeedState {
    queues: Vec<Queue>,
    subscriptions: Vec<Subscription>,
    attempts: Vec<OpenAttempt>,
    revoked: HashSet<String>,
    refuse_reconnect_tokens: bool,
    refusing_opens: HashMap<String, usize>,
    failing_opens: HashMap<String, usize>,
    held_opens: HashMap<String, HeldOpen>,
}

#[derive(Clone, Default)]
pub struct FakeNotifications {
    state: Arc<Mutex<FeedState>>,
    /// Every `ConsumeNonDurableEvents` call, counted before it is read.
    requests: Arc<AtomicUsize>,
    /// Refuse a `STARTS_WITH_GREEDY` filter the way RC does.
    rejects_greedy: bool,
}

impl FakeNotifications {
    /// How many `ConsumeNonDurableEvents` calls reached the fake.
    pub fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }

    pub fn subscriptions(&self) -> Vec<Subscription> {
        self.state.lock().unwrap().subscriptions.clone()
    }

    pub fn attempts(&self) -> Vec<OpenAttempt> {
        self.state.lock().unwrap().attempts.clone()
    }

    pub fn open_subscriptions(&self) -> Vec<Subscription> {
        self.subscriptions()
            .into_iter()
            .filter(|subscription| !subscription.is_closed())
            .collect()
    }

    /// Queue a created event for `address` on every queue whose filter covers
    /// it, and hand it to one of that queue's subscriptions.
    pub fn publish(&self, address: &str) {
        let mut state = self.state.lock().unwrap();
        for queue in state
            .queues
            .iter_mut()
            .filter(|queue| queue.covers(address))
        {
            queue.pending.push_back(address.to_owned());
            queue.dispatch();
        }
    }

    /// Refuse new subscriptions on `token` without ending its open streams.
    pub fn reject_new_opens(&self, token: &str) {
        self.state
            .lock()
            .unwrap()
            .revoked
            .insert(bearer(token).unwrap());
    }

    /// End every open stream opened with `token` with `UNAUTHENTICATED` and
    /// refuse new opens with it. The streams' queues keep their events.
    pub fn revoke(&self, token: &str) {
        let revoked = bearer(token);
        let mut state = self.state.lock().unwrap();
        state.revoked.insert(revoked.clone().unwrap());
        for queue in &mut state.queues {
            queue.consumers.retain(|consumer| {
                if consumer.subscription.bearer != revoked {
                    return true;
                }
                consumer
                    .subscription
                    .server_ended
                    .store(true, Ordering::SeqCst);
                let _ = consumer.sender.send(Err(Status::unauthenticated(
                    "Authentication failed for storage API. Ensure JWT is valid and not expired.",
                )));
                false
            });
        }
    }

    /// Refuse every reconnect token with `InvalidArgument`.
    pub fn refuse_reconnect_tokens(&self) {
        self.state.lock().unwrap().refuse_reconnect_tokens = true;
    }

    /// Refuse the next `count` opens that carry `token` with `UNAUTHENTICATED`.
    pub fn refuse_next_opens(&self, token: &str, count: usize) {
        self.state
            .lock()
            .unwrap()
            .refusing_opens
            .insert(bearer(token).unwrap(), count);
    }

    /// Fail the next `count` opens that carry `token` with `UNAVAILABLE`.
    pub fn fail_next_opens(&self, token: &str, count: usize) {
        self.state
            .lock()
            .unwrap()
            .failing_opens
            .insert(bearer(token).unwrap(), count);
    }

    /// Hold the next open that carries `token` before it is admitted.
    pub fn hold_next_open(&self, token: &str) -> HeldOpen {
        let held = HeldOpen {
            arrived: Arc::new(tokio::sync::Semaphore::new(0)),
            release: Arc::new(tokio::sync::Semaphore::new(0)),
        };
        self.state
            .lock()
            .unwrap()
            .held_opens
            .insert(bearer(token).unwrap(), held.clone());
        held
    }

    /// Wait until `predicate` holds over the subscriptions, and return them.
    pub async fn wait_for(
        &self,
        what: &str,
        predicate: impl Fn(&[Subscription]) -> bool,
    ) -> Vec<Subscription> {
        timeout(DEADLINE, async {
            loop {
                let seen = self.subscriptions();
                if predicate(&seen) {
                    return seen;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("within five seconds: {what}"))
    }

    /// Wait for a subscription carrying `token` and presenting `reconnect`.
    pub async fn wait_for_subscription(
        &self,
        token: &str,
        reconnect: Option<&str>,
    ) -> Subscription {
        let expected = bearer(token);
        let what = format!("a subscription on {token} presenting {reconnect:?}");
        let seen = self
            .wait_for(&what, |seen| {
                seen.iter().any(|subscription| {
                    subscription.bearer == expected
                        && subscription.reconnect_token.as_deref() == reconnect
                })
            })
            .await;
        seen.into_iter()
            .find(|subscription| {
                subscription.bearer == expected
                    && subscription.reconnect_token.as_deref() == reconnect
            })
            .unwrap()
    }

    /// Wait until every subscription has closed.
    pub async fn wait_all_closed(&self) {
        self.wait_for("every subscription closes", |seen| {
            seen.iter().all(Subscription::is_closed)
        })
        .await;
    }

    /// Admit an open, attaching it to its queue, or refuse it.
    fn admit(
        &self,
        bearer: Option<String>,
        reconnect_token: Option<String>,
        resource_ids: Vec<String>,
        filter_types: Vec<i32>,
    ) -> Result<NotificationStream, Status> {
        let mut state = self.state.lock().unwrap();
        let header = bearer.clone().unwrap_or_default();
        let joining = reconnect_token
            .as_deref()
            .and_then(|token| state.queues.iter().position(|queue| queue.token == token));
        let refusal = if state.revoked.contains(&header) {
            Some(Status::unauthenticated("bearer revoked"))
        } else if let Some(remaining) = state.refusing_opens.get_mut(&header)
            && *remaining > 0
        {
            *remaining -= 1;
            Some(Status::unauthenticated("bearer refused by the fixture"))
        } else if let Some(remaining) = state.failing_opens.get_mut(&header)
            && *remaining > 0
        {
            *remaining -= 1;
            Some(Status::unavailable("open failed by the fixture"))
        } else if reconnect_token.is_some() && state.refuse_reconnect_tokens {
            Some(Status::invalid_argument("reconnect token refused"))
        } else if reconnect_token.is_some() && joining.is_none() {
            Some(Status::invalid_argument("unknown reconnect token"))
        } else {
            None
        };
        state.attempts.push(OpenAttempt {
            bearer: bearer.clone(),
            reconnect_token: reconnect_token.clone(),
            refused_with: refusal.as_ref().map(Status::code),
        });
        if let Some(status) = refusal {
            return Err(status);
        }
        let at = joining.unwrap_or_else(|| {
            let token = format!("{RECONNECT_TOKEN_PREFIX}{}", state.queues.len());
            state.queues.push(Queue {
                token,
                resource_ids: resource_ids.clone(),
                pending: VecDeque::new(),
                consumers: Vec::new(),
                turn: 0,
            });
            state.queues.len() - 1
        });
        let (sender, receiver) = mpsc::unbounded_channel();
        let subscription = Subscription {
            bearer,
            reconnect_token,
            issued_token: state.queues[at].token.clone(),
            resource_ids,
            filter_types,
            closed: Arc::new(AtomicBool::new(false)),
            closed_notify: Arc::new(Notify::new()),
            server_ended: Arc::new(AtomicBool::new(false)),
        };
        state.subscriptions.push(subscription.clone());
        let queue = &mut state.queues[at];
        queue.consumers.push(Consumer {
            subscription: subscription.clone(),
            sender,
        });
        queue.dispatch();
        Ok(NotificationStream {
            receiver,
            closed: subscription.closed,
            closed_notify: subscription.closed_notify,
        })
    }
}

fn created_frame(address: &str, token: &str) -> notif::ConsumeNonDurableEventsResponse {
    let event = notif::Event {
        event_type: "omni.storage.created".into(),
        message: Some(Struct {
            fields: [(
                "resource_address".into(),
                Value {
                    kind: Some(Kind::StringValue(address.into())),
                },
            )]
            .into_iter()
            .collect(),
        }),
        ..Default::default()
    };
    notif::ConsumeNonDurableEventsResponse {
        events: vec![event],
        reconnect_token: token.into(),
    }
}

pub struct NotificationStream {
    receiver: mpsc::UnboundedReceiver<Result<notif::ConsumeNonDurableEventsResponse, Status>>,
    closed: Arc<AtomicBool>,
    closed_notify: Arc<Notify>,
}

impl Stream for NotificationStream {
    type Item = Result<notif::ConsumeNonDurableEventsResponse, Status>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.receiver.poll_recv(cx)
    }
}

impl Drop for NotificationStream {
    fn drop(&mut self) {
        // Detach from the queue before reporting the close, so nothing is
        // handed to this stream once a test has seen it closed.
        self.receiver.close();
        self.closed.store(true, Ordering::SeqCst);
        self.closed_notify.notify_waiters();
    }
}

#[tonic::async_trait]
impl notif::event_consumer_service_server::EventConsumerService for FakeNotifications {
    type ConsumeDurableEventsStream =
        Pin<Box<dyn Stream<Item = Result<notif::ConsumeDurableEventsResponse, Status>> + Send>>;
    type ConsumeNonDurableEventsStream = NotificationStream;

    async fn consume_durable_events(
        &self,
        _request: GrpcRequest<notif::ConsumeDurableEventsRequest>,
    ) -> Result<Response<Self::ConsumeDurableEventsStream>, Status> {
        Err(Status::unimplemented("durable events are not used"))
    }

    async fn consume_non_durable_events(
        &self,
        request: GrpcRequest<tonic::Streaming<notif::ConsumeNonDurableEventsRequest>>,
    ) -> Result<Response<Self::ConsumeNonDurableEventsStream>, Status> {
        self.requests.fetch_add(1, Ordering::SeqCst);
        let bearer = authorization(&request);
        let request = request
            .into_inner()
            .message()
            .await?
            .ok_or_else(|| Status::invalid_argument("missing watch request"))?;
        let reconnect_token = request.reconnect_token.filter(|token| !token.is_empty());
        let filters: Vec<_> = request
            .filter_groups
            .into_iter()
            .flat_map(|group| group.filters)
            .collect();
        let filter_types: Vec<i32> = filters.iter().map(|filter| filter.filter_type).collect();
        if self.rejects_greedy
            && filter_types.contains(&(notif::resource_filter::FilterType::StartsWithGreedy as i32))
        {
            return Err(Status::invalid_argument(RC_GREEDY_REFUSAL));
        }
        let resource_ids = filters
            .into_iter()
            .map(|filter| filter.resource_id)
            .collect();
        let held = self
            .state
            .lock()
            .unwrap()
            .held_opens
            .remove(&bearer.clone().unwrap_or_default());
        if let Some(held) = held {
            held.arrived.add_permits(1);
            held.release.acquire().await.unwrap().forget();
        }
        let stream = self.admit(bearer, reconnect_token, resource_ids, filter_types)?;
        Ok(Response::new(stream))
    }

    async fn create_durable_queue(
        &self,
        _request: GrpcRequest<notif::CreateDurableQueueRequest>,
    ) -> Result<Response<notif::CreateDurableQueueResponse>, Status> {
        Err(Status::unimplemented("durable queues are not used"))
    }

    async fn delete_durable_queue(
        &self,
        _request: GrpcRequest<notif::DeleteDurableQueueRequest>,
    ) -> Result<Response<notif::DeleteDurableQueueResponse>, Status> {
        Err(Status::unimplemented("durable queues are not used"))
    }

    async fn update_durable_queue(
        &self,
        _request: GrpcRequest<notif::UpdateDurableQueueRequest>,
    ) -> Result<Response<notif::UpdateDurableQueueResponse>, Status> {
        Err(Status::unimplemented("durable queues are not used"))
    }
}

pub async fn spawn_notification_server() -> (String, FakeNotifications) {
    spawn_notification_server_with(FakeNotifications::default()).await
}

/// A notification consumer that refuses deep-prefix filters, as RC does.
pub async fn spawn_greedy_rejecting_notification_server() -> (String, FakeNotifications) {
    spawn_notification_server_with(FakeNotifications {
        rejects_greedy: true,
        ..FakeNotifications::default()
    })
    .await
}

async fn spawn_notification_server_with(service: FakeNotifications) -> (String, FakeNotifications) {
    let observations = service.clone();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = listener.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        tonic::transport::Server::builder()
            .add_service(
                notif::event_consumer_service_server::EventConsumerServiceServer::new(service),
            )
            .serve_with_incoming(TcpListenerStream::new(listener))
            .await
            .expect("notification server");
    });
    (authority, observations)
}

/// Serve `/api/v1/auth-config`, the OIDC document and `/api/v1/services`
/// naming the loopback gRPC fakes. The token endpoint answers a
/// `client_credentials` grant for client `X` with the bearer
/// [`m2m_bearer`]`(X)`.
pub async fn spawn_discovery(cap_authority: &str, notif_authority: &str) -> wiremock::MockServer {
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    let server = MockServer::start().await;
    let base = server.uri();
    Mock::given(method("GET"))
        .and(path("/api/v1/auth-config"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "openid_configuration": format!("{base}/oidc"),
            "clients": { "default": { "client_id": "svc-client", "scope": "openid" } }
        })))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/oidc"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "issuer": base,
            "token_endpoint": format!("{base}/token"),
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(|request: &wiremock::Request| {
            let client_id = url::form_urlencoded::parse(&request.body)
                .find(|(key, _)| key == "client_id")
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default();
            ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "access_token": m2m_bearer(&client_id),
                "token_type": "Bearer",
                "expires_in": 3600
            }))
        })
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/api/v1/services"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(services_document(cap_authority, notif_authority)),
        )
        .mount(&server)
        .await;
    server
}

/// The v1 services document naming the loopback gRPC fakes.
pub fn services_document(cap_authority: &str, notif_authority: &str) -> serde_json::Value {
    serde_json::json!({
        "services": [
            {
                "type": "storage",
                "name": "storage",
                "id": "storage",
                "grpc": format!("grpc://{cap_authority}")
            },
            {
                "type": "notification-consumer",
                "name": "notification-consumer",
                "id": "notification-consumer",
                "grpc": format!("grpc://{notif_authority}")
            }
        ]
    })
}

/// The bearer the discovery fake's token endpoint mints for `client_id`.
pub fn m2m_bearer(client_id: &str) -> String {
    format!("m2m-bearer-{client_id}")
}

/// A `client_id` / `client_secret` credential bundle.
pub fn client_credentials(client_id: &str, client_secret: &str) -> SecretBundle {
    let mut credentials = SecretBundle::default();
    for (key, value) in [("client_id", client_id), ("client_secret", client_secret)] {
        credentials.fields.insert(
            key.into(),
            SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
        );
    }
    credentials
}

/// How a test connection locates the service.
#[derive(Clone, Copy, Debug)]
pub enum Route {
    /// `address` names the storage endpoint and `notification_address` the
    /// notification endpoint.
    Direct,
    /// `address` is a discovery URL whose `/api/v1/services` names both.
    Discovery,
}

/// A layer holding one connection to the loopback fakes, authenticated with a
/// host-supplied bearer.
pub struct Deployment {
    pub layer: LayerHandle,
    pub key: ConnectionKey,
    pub notifications: FakeNotifications,
    pub capabilities: FakeCapabilities,
    pub capabilities_authority: String,
    /// Keeps the discovery server alive for a discovery route.
    pub discovery: Option<wiremock::MockServer>,
}

impl Deployment {
    pub async fn start(route: Route, token: &str) -> Self {
        Self::start_with(route, oauth_bundle(token, None, None)).await
    }

    /// [`Self::start`] with any credential bundle.
    pub async fn start_with(route: Route, credentials: SecretBundle) -> Self {
        let (cap_authority, capabilities) = spawn_capabilities_server().await;
        let (notif_authority, notifications) = spawn_notification_server().await;
        let discovery = match route {
            Route::Direct => None,
            Route::Discovery => Some(spawn_discovery(&cap_authority, &notif_authority).await),
        };
        let config = match &discovery {
            None => HashMap::from([
                (
                    "address".into(),
                    ConfigValue::String(format!("grpc://{cap_authority}")),
                ),
                (
                    config::NOTIFICATION_ADDRESS_KEY.into(),
                    ConfigValue::String(format!("grpc://{notif_authority}")),
                ),
            ]),
            Some(server) => HashMap::from([("address".into(), ConfigValue::String(server.uri()))]),
        };
        let (layer, key) = connected_layer_with("watch-rotation", config, credentials).await;
        Self {
            layer,
            key,
            notifications,
            capabilities,
            capabilities_authority: cap_authority,
            discovery,
        }
    }

    /// Count token requests for one grant type on this discovery deployment.
    pub async fn count_grant_posts(&self, grant_type: &str) -> usize {
        self.discovery
            .as_ref()
            .expect("discovery deployment")
            .received_requests()
            .await
            .expect("discovery requests are recorded")
            .into_iter()
            .filter(|request| request.method == "POST" && request.url.path() == "/token")
            .filter(|request| {
                url::form_urlencoded::parse(&request.body)
                    .any(|(key, value)| key == "grant_type" && value == grant_type)
            })
            .count()
    }

    /// Replace the connection's bearer through the host's credential update.
    pub async fn rotate(&self, token: &str) {
        self.update(oauth_bundle(token, None, None)).await;
    }

    /// Replace the connection's credentials through the host's update.
    pub async fn update(&self, credentials: SecretBundle) {
        let rotated = timeout(
            DEADLINE,
            self.layer.update_connection_credentials(
                Request::new(UpdateConnectionCredentialsRequest {
                    key: self.key.clone(),
                    credentials,
                }),
                None,
            ),
        )
        .await
        .expect("rotation completes within five seconds")
        .expect("the host can replace its access token");
        assert!(matches!(
            rotated.auth_state,
            ConnectionAuthState::Authenticated { .. }
        ));
    }
}

/// Build a layer named `name` and add one connection with `config`,
/// authenticated with the host-supplied `token`.
pub async fn connected_layer(
    name: &str,
    config: HashMap<String, ConfigValue>,
    token: &str,
) -> (LayerHandle, ConnectionKey) {
    connected_layer_with(name, config, oauth_bundle(token, None, None)).await
}

/// [`connected_layer`] with any credential bundle.
pub async fn connected_layer_with(
    name: &str,
    config: HashMap<String, ConfigValue>,
    credentials: SecretBundle,
) -> (LayerHandle, ConnectionKey) {
    timeout(DEADLINE, async {
        let layer = OmniverseStorageLayerFactory::default()
            .create_backend(name, &HashMap::new(), None)
            .await
            .expect("create layer");
        let connection = layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: name.into(),
                    connection: ConnectionRequest {
                        backend_kind: config::KIND.into(),
                        config,
                        credentials,
                        persist: false,
                        display_name: None,
                    },
                }),
                None,
            )
            .await
            .expect("add connection");
        assert!(
            matches!(
                connection.auth_state,
                ConnectionAuthState::Authenticated { .. }
            ),
            "the connection authenticates, got {:?}",
            connection.auth_state
        );
        let key = ConnectionKey {
            target: name.into(),
            id: connection.id,
        };
        (layer, key)
    })
    .await
    .expect("the layer connects within five seconds")
}

pub async fn watch(layer: &dyn Layer, prefix: &str) -> ChangeStream {
    watch_with(layer, prefix, false).await.expect("watch opens")
}

pub async fn watch_with(
    layer: &dyn Layer,
    prefix: &str,
    recursive: bool,
) -> ovstorage_plugin::Result<ChangeStream> {
    timeout(
        DEADLINE,
        layer.watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: prefix.parse().unwrap(),
                options: WatchDirectoryOptions {
                    recursive,
                    ..Default::default()
                },
            }),
            None,
        ),
    )
    .await
    .expect("watch settles within five seconds")
}

/// Read the next item on a blocking worker, so the test runtime keeps driving
/// h2 while the bridge's own runtime polls the response stream.
pub async fn next_event(
    mut stream: ChangeStream,
) -> (ChangeStream, Option<ovstorage_plugin::Result<ChangeEvent>>) {
    timeout(
        DEADLINE,
        tokio::task::spawn_blocking(move || {
            let event = stream.next();
            (stream, event)
        }),
    )
    .await
    .expect("watch delivers within five seconds")
    .expect("watch reader completes")
}

/// Every item up to the end of the stream.
pub async fn drain(stream: ChangeStream) -> Vec<ovstorage_plugin::Result<ChangeEvent>> {
    timeout(
        Duration::from_secs(20),
        tokio::task::spawn_blocking(move || stream.collect()),
    )
    .await
    .expect("watch ends within twenty seconds")
    .expect("watch reader completes")
}

pub fn assert_created(event: Option<ovstorage_plugin::Result<ChangeEvent>>, expected: &str) {
    match event.expect("watch remains live").expect("valid change") {
        ChangeEvent::Object { address, kind, .. } => {
            assert_eq!(address.as_str(), expected);
            assert_eq!(kind, ChangeKind::Created);
        }
        other => panic!("expected a created object at {expected}, got {other:?}"),
    }
}

pub async fn expect_created(stream: ChangeStream, expected: &str) -> ChangeStream {
    let (stream, event) = next_event(stream).await;
    assert_created(event, expected);
    stream
}

pub async fn expect_lapsed(stream: ChangeStream) -> ChangeStream {
    let (stream, event) = next_event(stream).await;
    match event.expect("watch remains live").expect("valid change") {
        ChangeEvent::Lapsed { .. } => stream,
        other => panic!("expected Lapsed, got {other:?}"),
    }
}

/// Drop the consumer and wait until no subscription for `prefix` stays open.
/// Nothing is published meanwhile: an idle watch must close on drop alone.
pub async fn close_watch(stream: ChangeStream, server: &FakeNotifications, prefix: &str) {
    drop(stream);
    server
        .wait_for("dropping the consumer closes its server streams", |seen| {
            seen.iter()
                .filter(|subscription| subscription.watches(prefix))
                .all(Subscription::is_closed)
        })
        .await;
}
