// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

use std::collections::{HashMap, HashSet, VecDeque};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};

use futures::{Stream, StreamExt};
use ovstorage_plugin::content_cache::reqwest::checksum::{StreamingVerifier, verified_stream};
use ovstorage_plugin::content_cache::reqwest::parallel::{
    self, LayerPartLimits, ParallelRead, ParallelReadConfig, PartAnswer, PartGuard, PartLimiter,
    PartSender,
};
use ovstorage_plugin::content_cache::reqwest::resource::{Presign, same_http_resource};
use ovstorage_plugin::subscription::WatchCoalescer;
use ovstorage_plugin::*;
use ovstorage_plugin::{
    AccessDecision, AccessOps, BackendChangeStream, BackendItemInfo, CopyOptions,
    CreateDirectoryOptions, DeleteDirectoryOptions, DeleteOptions, IfDestExists, ListOptions,
    ListVersionsOptions, ObjectKind, ReadOptions, ReadResult, RenameOptions, ResolvedTarget,
    StatOptions, UpdateMetadataOptions, WatchDirectoryOptions, WriteRedirectBatch, WriteStep,
    race_cancel, reject_pinned_for_mutation,
};
use reqwest::header::AUTHORIZATION;

const PINNED_VERSION_KEYS: &[&str] = &["generation"];
use serde::{Deserialize, Serialize};
use tracing::{Instrument, warn};

mod auth;
mod content_cache;
mod convert;
mod driver;
mod error_body;
mod fallback;
mod layer;

mod parse;
mod promotion;
mod sign;
mod signing;
mod subscription;

use auth::{Authenticator, CredentialSource};
use convert::require_version_only_if_match;
use error_body::provider_detail;
use parse::{
    ChecksumAccess, GcsList, GcsObject, ParsedObject, RewriteResponse, TestIamPermissionsResponse,
    parse_object,
};
use sign::{DEFAULT_EXPIRY_SECONDS, V4Request, sign_url};

const DEFAULT_ENDPOINT: &str = "https://storage.googleapis.com";
const HTTP_USER_AGENT: &str = concat!("ovstorage-plugin-gcs/", env!("CARGO_PKG_VERSION"));
const RESULT_CAPTURE_BODY_BYTES: u32 = 64 * 1024;
const MAX_MEDIA_PART_RESUMES: u32 = 5;
/// Media responses report the object generation that served the bytes.
const GENERATION_HEADER: &str = "x-goog-generation";
/// GCS object size cap (5 TiB). Sentinel length on resumable redirects
/// when body size is unknown; the host uses chunked encoding and the
/// real length is settled at end-of-stream.
const GCS_MAX_OBJECT_BYTES: u64 = 5 * 1024 * 1024 * 1024 * 1024;

/// Continuation tokens retained by the unbudgeted streaming walk.
///
/// The walk remembers a fixed window to detect nearby cycles while keeping
/// memory bounded across arbitrarily many pages.
const LIST_STREAM_TOKEN_WINDOW: usize = 32;

struct GcsListPage {
    items: Vec<ObjectInfo>,
    next_page_token: Option<String>,
}

type GcsListPageStream = Pin<Box<dyn Stream<Item = Result<GcsListPage>> + Send + 'static>>;

/// IAM probe endpoint. The JSON API *method* is named `testIamPermissions`, but
/// its REST URL path segment is `iam/testPermissions` — no `Iam` infix. The
/// docs page is titled `testIamPermissions` while the request line under it
/// reads `GET .../b/<bucket>/iam/testPermissions`; using the method name in the
/// path 404s.
const TEST_IAM_PERMISSIONS_PATH: &str = "iam/testPermissions";

/// The static backend descriptor; converted to the v2 `LayerKindDescriptor`
/// via `descriptor_to_layer_kind` at the factory/layer surface.
pub(crate) fn kind_descriptor() -> StorageBackendKindDescriptor {
    let mut config_schema = vec![
        text_field(
            "bucket",
            "Bucket",
            true,
            Some("example-bucket"),
            Some("GCS bucket served by this connection"),
            false,
        ),
        text_field(
            "project_id",
            "Project ID",
            false,
            Some("example-project"),
            Some("Optional Google Cloud project used by provider-native operations"),
            true,
        ),
        text_field(
            "service_account",
            "Service account",
            false,
            Some("storage-reader@example-project.iam.gserviceaccount.com"),
            Some("Optional named service account in the GCS credential chain"),
            true,
        ),
        url_field(
            "endpoint",
            "Endpoint",
            false,
            Some("https://storage.googleapis.com"),
            Some("Optional endpoint override for GCS-compatible deployments"),
            true,
        ),
        watch_text_field(
            "pubsub_subscription",
            "Pub/Sub subscription",
            Some("projects/example-project/subscriptions/object-changes"),
            Some(
                "Cloud Pub/Sub subscription that receives Cloud Storage object-change notifications",
            ),
        ),
        watch_int_field(
            "pubsub_pull_max",
            "Pub/Sub pull max",
            Some(100),
            Some("Maximum Pub/Sub messages requested per pull for directory watches"),
            Some("100"),
        ),
    ];
    config_schema.extend(ovstorage_plugin::content_cache::config_fields());
    config_schema.extend(parallel::config_fields());
    StorageBackendKindDescriptor {
        kind: "gcs".into(),
        display_name: "Google Cloud Storage".into(),
        description: Some(
            "Native Google Cloud Storage provider with JSON REST, V4 signed URLs, resumable uploads, and ADC credential discovery".into(),
        ),
        config_schema,
        credential_schema: vec![
                CredentialField {
                    key: "service_account_key".into(),
                    display_name: "Credentials JSON".into(),
                    default: None,
                    help: Some(
                        "Inline ADC JSON (service_account, authorized_user, external_account, or impersonated_service_account) for deployments that do not use an ADC file".into(),
                    ),
                    advanced: false,
                },
                CredentialField {
                    key: "file_path".into(),
                    display_name: "ADC file path".into(),
                    default: Some(
                        "~/.config/gcloud/application_default_credentials.json".into(),
                    ),
                    help: Some(
                        "Path to an ADC JSON file (service_account, authorized_user, external_account, or impersonated_service_account)".into(),
                    ),
                    advanced: false,
                },
        ],
        credential_methods: vec![
                CredentialMethod {
                    // Key kept stable for existing configs; the display text
                    // follows the field, which accepts all four ADC types.
                    key: "service_account_key".into(),
                    display_name: "Credentials JSON (ADC)".into(),
                    fields: vec!["service_account_key".into()],
                    help: Some(
                        "Paste an ADC JSON credential: service_account, authorized_user, external_account, or impersonated_service_account.".into(),
                    ),
                    advanced: false,
                },
                CredentialMethod {
                    key: "gcloud_adc_file".into(),
                    display_name: "Credentials from ADC file".into(),
                    fields: vec!["file_path".into()],
                    help: Some(
                        "Reads an ADC JSON file — `gcloud auth application-default login` output (optionally with `--impersonate-service-account`), or a workload-identity `external_account` file.".into(),
                    ),
                    advanced: false,
                },
        ],
        icon: None,
        supports_runtime_add: true,
        supports_user_metadata: true,
    }
}

#[derive(Clone)]
pub struct GcsBackend {
    config: GcsConnectionConfig,
    parallel: PartLimiter,
    /// The direct client. It builds every request and carries every one that
    /// does not take the content cache.
    http: reqwest::Client,
    /// The content-cache route, when one is configured.
    cache_http: Option<content_cache::CacheClient>,
    auth: Arc<Authenticator>,
    /// Per-connection watch coalescer: concurrent `watch_directory` calls
    /// (any prefix, any principal) merge onto ONE Pub/Sub pull consumer per
    /// connection, fanning events out prefix-filtered per subscriber.
    watch_coalescer: Arc<WatchCoalescer>,
}

// The directory fold preserves every file and its order, but looks ahead and
// may synthesize directories. Keep one checksum decision per native file so
// only a file yielded by the fold can trigger its lookup or refusal.
type ListChecksumLookups = Arc<parking_lot::Mutex<VecDeque<ChecksumAccess>>>;

struct GcsListWalkState {
    backend: GcsBackend,
    target: GcsObjectRef,
    recursive: bool,
    checksum_lookups: Option<ListChecksumLookups>,
    cancel: Option<CancellationToken>,
    listed_marker_name: String,
    /// The JSON API `nextPageToken` the walk follows privately.
    page_token: Option<String>,
    done: bool,
}

#[derive(Clone, Copy)]
enum StorageRequest {
    Classified,
    DirectControl,
    Media { is_part: bool },
}

struct StorageResponse {
    response: reqwest::Response,
    /// What the final hop sent, when every hop of the chain went direct.
    media_headers: Option<MediaHeaders>,
}

#[derive(Clone)]
struct MediaHeaders {
    /// SHA-256 of the `Authorization` the final hop carried, if any.
    bearer_fingerprint: Option<[u8; 32]>,
}

/// Pull-driven page flattener for GCS object listings.
///
/// At most one converted service response and the preceding page's marker
/// addresses are retained. Continuation-cycle detection uses a fixed-size
/// window so state stays bounded even when a consumer walks an arbitrarily
/// large prefix.
struct GcsListStream {
    pages: GcsListPageStream,
    current_items: std::vec::IntoIter<ObjectInfo>,
    /// Concrete directory markers from the immediately preceding native
    /// page. GCS can split a marker and its matching common prefix across one
    /// page boundary; retaining only that page-sized set keeps the stream
    /// bounded while preferring the concrete entry.
    previous_page_marker_addresses: HashSet<String>,
    pending_next_page_token: Option<Option<String>>,
    continuation: Option<String>,
    recent_tokens: VecDeque<String>,
    requested_prefix: Url,
    cancel: Option<CancellationToken>,
    done: bool,
}

impl GcsListStream {
    fn new(
        pages: GcsListPageStream,
        requested_prefix: Url,
        cancel: Option<CancellationToken>,
    ) -> Self {
        Self {
            pages,
            current_items: Vec::new().into_iter(),
            previous_page_marker_addresses: HashSet::new(),
            pending_next_page_token: None,
            continuation: None,
            recent_tokens: VecDeque::new(),
            requested_prefix,
            cancel,
            done: false,
        }
    }

    fn repeated_token_error(&self) -> Error {
        Error::new(
            ErrorCode::Transient,
            format!(
                "GCS list of '{}' could not be completed: the service reissued a continuation \
                 token it had already handed back, so the listing cannot be advanced; refusing \
                 to return a partial listing that callers could mistake for complete",
                RedactedUrl(&self.requested_prefix)
            ),
        )
    }
}

impl Stream for GcsListStream {
    type Item = Result<ObjectInfo>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            if self.done {
                return Poll::Ready(None);
            }
            if self
                .cancel
                .as_ref()
                .is_some_and(CancellationToken::is_cancelled)
            {
                self.done = true;
                return Poll::Ready(Some(Err(Error::new(
                    ErrorCode::Cancelled,
                    "list_stream cancelled",
                ))));
            }
            if let Some(item) = self.current_items.next() {
                return Poll::Ready(Some(Ok(item)));
            }

            if let Some(next_page_token) = self.pending_next_page_token.take() {
                match next_page_token {
                    Some(token) => {
                        let no_progress = self.continuation.as_deref() == Some(token.as_str());
                        let recent_cycle = self.recent_tokens.iter().any(|seen| seen == &token);
                        if no_progress || recent_cycle {
                            self.done = true;
                            return Poll::Ready(Some(Err(self.repeated_token_error())));
                        }
                        if self.recent_tokens.len() == LIST_STREAM_TOKEN_WINDOW {
                            self.recent_tokens.pop_front();
                        }
                        self.recent_tokens.push_back(token.clone());
                        self.continuation = Some(token);
                    }
                    None => {
                        self.done = true;
                        return Poll::Ready(None);
                    }
                }
            }

            match self.pages.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Ok(mut page))) => {
                    let marker_addresses = page
                        .items
                        .iter()
                        .filter(|item| item.kind == ObjectKind::DirectoryMarker)
                        .map(|item| item.address.as_str().to_string())
                        .collect();
                    page.items.retain(|item| {
                        item.kind != ObjectKind::DirectoryInferred
                            || !self
                                .previous_page_marker_addresses
                                .contains(item.address.as_str())
                    });
                    self.previous_page_marker_addresses = marker_addresses;
                    self.current_items = page.items.into_iter();
                    self.pending_next_page_token = Some(page.next_page_token);
                }
                Poll::Ready(Some(Err(error))) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(error)));
                }
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(None);
                }
            }
        }
    }
}

/// `bearer_auth` variant that no-ops on an empty token so anonymous and
/// authenticated request paths share one builder chain.
trait MaybeBearerAuth {
    fn maybe_bearer_auth(self, token: String) -> Self;
}

impl MaybeBearerAuth for reqwest::RequestBuilder {
    fn maybe_bearer_auth(self, token: String) -> Self {
        if token.is_empty() {
            self
        } else {
            self.bearer_auth(token)
        }
    }
}

impl GcsBackend {
    /// The connection's credential. Its refusal epoch and IdP-refusal latch are
    /// what `GcsLayer`'s promotion witness reads.
    pub(crate) fn authenticator(&self) -> &Authenticator {
        &self.auth
    }

    /// Send one storage request and record what the answer says about this
    /// connection's credential.
    ///
    /// Every storage request in this crate goes through here, which is what
    /// makes the judgment complete — but nothing in the type system enforces
    /// that. A new storage call site that executes a client directly would send
    /// an unjudged request, and the connection would simply never promote on
    /// it. IdP exchanges and Pub/Sub calls bypass this method deliberately on
    /// the control client because neither is storage-origin evidence.
    ///
    /// The request is routed by what its method and URL say it is, and by
    /// whether it carries the bearer: a bearer-authorized media download goes
    /// direct (`RequestClass::route_for`). A call site whose request must stay
    /// off the content cache regardless — because the ANSWER is what it is
    /// after, not the bytes — uses [`Self::send_direct`].
    async fn send(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        Ok(self
            .send_as(request, StorageRequest::Classified)
            .await?
            .response)
    }

    /// Send one storage request on the direct client whatever its method and
    /// URL would classify it as, and judge it like any other.
    ///
    /// For the two requests that ask the origin what it makes of this
    /// credential: the driver's verify probe and `testIamPermissions`. Only the
    /// origin can answer that, so neither may be routed through the content
    /// cache, where the answer would be whatever the proxy does with the
    /// request. A proxy that is down fails them `Transient`, which the lenient
    /// verify reads as "not refuted" — a connection would report
    /// `Authenticated` with no origin ever having seen its bearer. A proxy that
    /// misbehaves — storing what it should not, or keying on the URL without
    /// the `Authorization` header, as nginx does by default — would hand one
    /// principal's verdict to another. Auth and authorization endpoints are the
    /// standing exclusion from the cache for exactly these reasons, and these
    /// two requests are that class dressed as storage reads.
    async fn send_direct(&self, request: reqwest::RequestBuilder) -> Result<reqwest::Response> {
        Ok(self
            .send_as(request, StorageRequest::DirectControl)
            .await?
            .response)
    }

    /// Route the request and record promotion evidence from its final response.
    async fn send_as(
        &self,
        request: reqwest::RequestBuilder,
        mode: StorageRequest,
    ) -> Result<StorageResponse> {
        let request = request.build().map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("GCS request could not be built: {err}"),
            )
        })?;
        let class = match mode {
            StorageRequest::Classified => content_cache::classify(request.method(), request.url()),
            StorageRequest::DirectControl => {
                ovstorage_plugin::content_cache::RequestClass::ControlPlane
            }
            StorageRequest::Media { .. } => ovstorage_plugin::content_cache::RequestClass::Data,
        };
        let is_part = matches!(mode, StorageRequest::Media { is_part: true });
        let request_url = request.url().to_string();
        // The request is built rather than sent through the builder so the
        // redirect watch can wrap the whole chain.
        let (outcome, bearer_survived) = promotion::watching_redirects(
            self.send_following_redirects(request, class, &request_url, is_part),
        )
        .await;
        let (response, cache_status, media_headers) = outcome?;
        let provenance = if !bearer_survived {
            Provenance::BearerStripped
        } else if cache_status.is_some_and(|status| !content_cache::origin_answered(&status)) {
            Provenance::CacheReplay
        } else {
            Provenance::Origin
        };
        note_promotion_evidence(&self.auth, provenance, &response);
        Ok(StorageResponse {
            response,
            media_headers,
        })
    }

    /// Send `request` and follow every redirect under the shared rule
    /// (`ovstorage_plugin::redirect_chain`): a hop to another origin carries
    /// neither the bearer nor any `x-goog-*` header, and a hop back to the
    /// origin the request started on carries them again.
    ///
    /// Every hop is routed for itself. A hop the shared rule sends through
    /// the content cache keeps its logical HTTPS URL until immediately before
    /// the proxy transmission; anything else — a bearer-authorized
    /// `alt=media` download, a plain-`http` hop, and every request when no
    /// cache is configured — goes direct.
    ///
    /// Returns the final response together with the cache status it carried,
    /// when the cache served the final hop: the evidence judgment needs to
    /// know whether the origin answered THIS request or the cache replayed an
    /// earlier one. When no hop went through the cache it also returns what
    /// the final hop sent ([`MediaHeaders`]), which a media part compares
    /// with the read's first response.
    ///
    /// A part (`is_part`) holds an origin slot from the parallel limiter for
    /// each direct hop, and keeps the final hop's slot in the response for
    /// its body read. Its time budget runs only while a hop is being sent,
    /// not while the part waits for a slot.
    async fn send_following_redirects(
        &self,
        mut request: reqwest::Request,
        class: ovstorage_plugin::content_cache::RequestClass,
        original_url: &str,
        is_part: bool,
    ) -> Result<(
        reqwest::Response,
        Option<ovstorage_plugin::content_cache::CacheStatus>,
        Option<MediaHeaders>,
    )> {
        use ovstorage_plugin::redirect_chain::{FollowError, FollowOptions, RedirectChain};
        use sha2::{Digest, Sha256};
        // One deadline for the chain, as when the client followed by itself:
        // its timeout bounded every hop together. A part keeps its own
        // budget below instead, so queueing for a slot does not spend it.
        let mut chain = RedirectChain::with_options(
            &request,
            FollowOptions {
                client_timeout: (!is_part).then_some(HTTP_TIMEOUT),
                ..FollowOptions::default()
            },
        );
        let mut remaining = HTTP_TIMEOUT;
        let mut via_cache = false;
        loop {
            let replay = request.try_clone();
            let cache_http = self.cache_http.as_ref().filter(|_| {
                content_cache::route(&request, class, false)
                    == ovstorage_plugin::content_cache::Route::ContentCache
            });
            via_cache |= cache_http.is_some();
            let bearer_fingerprint = request
                .headers()
                .get(AUTHORIZATION)
                .map(|value| Sha256::digest(value.as_bytes()).into());
            let (mut response, cache_status, permit) = if let Some(cache_http) = cache_http {
                let logical = replay.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::Internal,
                        "GCS cache-routed read request body is not replayable",
                    )
                })?;
                let response = cache_http.send(request, class).await?.map_err(|error| {
                    Error::new(
                        ErrorCode::Transient,
                        format!(
                            "GCS HTTP transport error for {original_url}: {}",
                            FollowError::Transport(error).describe()
                        ),
                    )
                })?;
                let cache_status = self.note_content_cache_status(&response, logical);
                (response, Some(cache_status), None)
            } else {
                let permit = if is_part {
                    *request.timeout_mut() = Some(remaining);
                    Some(self.parallel.acquire_for(request.url()).await?)
                } else {
                    None
                };
                let started = tokio::time::Instant::now();
                let response = self.http.execute(request).await.map_err(|error| {
                    Error::new(
                        ErrorCode::Transient,
                        format!(
                            "GCS HTTP transport error: {}",
                            FollowError::Transport(error).describe()
                        ),
                    )
                })?;
                remaining = remaining.saturating_sub(started.elapsed());
                (response, None, permit)
            };
            match chain.next(&response, replay) {
                Ok(Some(next)) => {
                    promotion::note_redirect_hop(chain.hop_is_credentialed());
                    // This hop's slot is released before the next hop queues.
                    request = next;
                }
                Ok(None) => {
                    // The final response keeps its slot through the body read.
                    if let Some(permit) = permit {
                        response.extensions_mut().insert(Arc::new(permit));
                    }
                    let media_headers = (!via_cache).then_some(MediaHeaders { bearer_fingerprint });
                    return Ok((response, cache_status, media_headers));
                }
                // Fails rather than handing the caller an unfollowed `3xx`
                // that would flow on into body parsing. The URL is left out:
                // on the direct path it can be a resumable-upload session,
                // whose `upload_id` is a capability.
                Err(error) => {
                    return Err(Error::new(
                        ErrorCode::Transient,
                        format!("GCS HTTP transport error: {error}"),
                    ));
                }
            }
        }
    }

    /// Log and count what the content cache says about one response, and hand
    /// the status back so the caller can tell a fetched answer from a replay.
    /// `request` is the logical request for this hop, its URL still `https`
    /// and still carrying any signed query, so the event names the origin
    /// through [`RedactedUrl`] and never the transmit form.
    fn note_content_cache_status(
        &self,
        response: &reqwest::Response,
        request: &reqwest::Request,
    ) -> ovstorage_plugin::content_cache::CacheStatus {
        let cache_status = ovstorage_plugin::content_cache::CacheStatus::from_headers(
            response.headers().iter().filter_map(|(name, value)| {
                value.to_str().ok().map(|value| (name.as_str(), value))
            }),
        );
        tracing::debug!(
            plugin = "gcs",
            content_cache.status = %cache_status.status_or_none(),
            content_cache.via = %cache_status.via_or_none(),
            content_cache.age = %cache_status.age_or_none(),
            http.method = %request.method(),
            http.version = ?response.version(),
            url = %RedactedUrl(request.url()),
            "gcs: content-cache response"
        );
        cache_status.record_metric_for(ovstorage_plugin::content_cache::route_label::GCS);
        cache_status
    }

    fn new(
        config: GcsConnectionConfig,
        http: reqwest::Client,
        cache_http: Option<content_cache::CacheClient>,
        auth: Arc<Authenticator>,
        part_limits: &LayerPartLimits,
    ) -> Self {
        let watch_coalescer = WatchCoalescer::new();
        Self {
            parallel: part_limits.for_connection(config.parallel),
            config,
            http,
            cache_http,
            auth,
            watch_coalescer,
        }
    }

    /// The per-connection watch coalescer that merges concurrent
    /// `watch_directory` calls onto one Pub/Sub pull consumer.
    pub(crate) fn watch_coalescer(&self) -> &Arc<WatchCoalescer> {
        &self.watch_coalescer
    }

    fn parse_target(&self, target: &ResolvedTarget, require_object: bool) -> Result<GcsObjectRef> {
        let parsed = parse_gcs_address(&target.resolved_address)?;
        if parsed.bucket != self.config.bucket {
            return Err(Error::new(
                ErrorCode::NoRoute,
                "GCS address bucket is not served by this connection",
            ));
        }
        if require_object && parsed.object.is_empty() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "GCS object operation requires a non-empty object name",
            ));
        }
        Ok(parsed)
    }

    fn endpoint(&self) -> &str {
        self.config.endpoint.as_deref().unwrap_or(DEFAULT_ENDPOINT)
    }

    fn object_url(&self, bucket: &str, object: &str) -> String {
        format!(
            "{}/storage/v1/b/{}/o/{}",
            self.endpoint(),
            urlencoding::encode(bucket),
            urlencoding::encode(object)
        )
    }

    fn list_url(&self, bucket: &str) -> String {
        format!(
            "{}/storage/v1/b/{}/o",
            self.endpoint(),
            urlencoding::encode(bucket)
        )
    }

    fn upload_url(&self, bucket: &str) -> String {
        format!(
            "{}/upload/storage/v1/b/{}/o",
            self.endpoint(),
            urlencoding::encode(bucket)
        )
    }

    fn rewrite_url(
        &self,
        src_bucket: &str,
        src_object: &str,
        dst_bucket: &str,
        dst_object: &str,
    ) -> String {
        format!(
            "{}/storage/v1/b/{}/o/{}/rewriteTo/b/{}/o/{}",
            self.endpoint(),
            urlencoding::encode(src_bucket),
            urlencoding::encode(src_object),
            urlencoding::encode(dst_bucket),
            urlencoding::encode(dst_object),
        )
    }

    async fn bearer_token(&self) -> Result<String> {
        self.auth.access_token().await
    }

    async fn fetch_object(
        &self,
        object: &GcsObjectRef,
        require_checksums: bool,
    ) -> Result<GcsObject> {
        let token = self.bearer_token().await?;
        let mut projection = String::from(
            "bucket,name,etag,generation,metageneration,size,updated,timeCreated,md5Hash,crc32c,storageClass,contentType,contentEncoding,contentLanguage,contentDisposition,cacheControl,customTime,temporaryHold,eventBasedHold,retentionExpirationTime,metadata",
        );
        if require_checksums {
            projection.push_str(",customerEncryption(encryptionAlgorithm)");
        }
        let mut request = self
            .http
            .get(self.object_url(&object.bucket, &object.object))
            .query(&[("fields", projection)])
            .maybe_bearer_auth(token);
        if let Some(generation) = object.generation_selector() {
            request = request.query(&[("generation", generation.as_str())]);
        }
        let response = self.send(request).await?;
        let found = decode_object(response).await?;
        if require_checksums {
            found.checksum_access().ensure_access()?;
        }
        Ok(found)
    }

    /// One cheap read-only RPC for the connection driver's verify:
    /// `objects.list` with `maxResults=1` on the configured bucket. GCS
    /// splits the auth verdict natively by status (401 = bad/expired
    /// credentials via `ensure_success`; 403 = valid-but-unauthorized), so
    /// the driver classifies the MAPPED error — no raw-response plumbing.
    ///
    /// Sent direct, never through the content cache: see [`Self::send_direct`].
    pub(crate) async fn verify_probe(&self) -> Result<()> {
        let token = self.bearer_token().await?;
        let request = self
            .http
            .get(self.list_url(&self.config.bucket))
            .query(&[("maxResults", "1"), ("fields", "items(name)")])
            .maybe_bearer_auth(token);
        let response = self.send_direct(request).await?;
        let _: GcsList = decode_json(response).await?;
        Ok(())
    }

    async fn directory_has_descendants(&self, bucket: &str, prefix: &str) -> Result<bool> {
        let token = self.bearer_token().await?;
        let request = self
            .http
            .get(self.list_url(bucket))
            .query(&[
                ("prefix", prefix),
                ("maxResults", "1"),
                ("fields", "items(name)"),
            ])
            .maybe_bearer_auth(token);
        let response = self.send(request).await?;
        let listing: GcsList = decode_json(response).await?;
        Ok(!listing.items.is_empty())
    }
}

/// The GCS object/data operations used by the native Layer slots.
/// `crate::layer::GcsLayer` delegates its operation slots here.
impl GcsBackend {
    pub async fn stat(
        &self,
        target: ResolvedTarget,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "gcs.stat",
            op = "stat",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let object = self.parse_target(&target, false)?;
                if object.object.is_empty() {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "GCS stat at the bucket root is not supported",
                    ));
                }
                let require_checksums = opts.fields.contains(InfoFields::CHECKSUMS);
                match self.fetch_object(&object, require_checksums).await {
                    Ok(found) => {
                        let parsed = parse_object(&found)?;
                        let mut info =
                            materialize_versioned_info(&target.resolved_address, parsed)?;
                        if object.object.ends_with('/') {
                            // A directory kind carries no pin.
                            info.kind = ObjectKind::DirectoryMarker;
                            info.versioned_address = None;
                        }
                        return Ok(info);
                    }
                    Err(err) if err.code() == ErrorCode::NotFound => {}
                    Err(err) => return Err(err),
                }
                // Flat-backend fallback: slash-form marker, then a bounded
                // prefix probe for an inferred directory.
                if !object.object.ends_with('/') {
                    let marker_object = GcsObjectRef {
                        bucket: object.bucket.clone(),
                        object: directory_marker_name(&object.object),
                        selector: None,
                    };
                    match self.fetch_object(&marker_object, require_checksums).await {
                        Ok(found) => {
                            let parsed = parse_object(&found)?;
                            let mut info =
                                materialize_versioned_info(&target.resolved_address, parsed)?;
                            info.kind = ObjectKind::DirectoryMarker;
                            info.versioned_address = None;
                            return Ok(info);
                        }
                        Err(err) if err.code() == ErrorCode::NotFound => {}
                        Err(err) => return Err(err),
                    }
                }
                let probe_prefix = directory_marker_name(&object.object);
                if self
                    .directory_has_descendants(&object.bucket, &probe_prefix)
                    .await?
                {
                    return Ok(inferred_directory_info(&target.resolved_address));
                }
                Err(Error::new(ErrorCode::NotFound, "GCS object not found"))
            }
            .instrument(span),
        )
        .await
    }

    pub async fn read(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let span = tracing::debug_span!(
            "gcs.read",
            op = "read",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        let stream_cancel = cancel.clone();
        race_cancel(
            cancel.as_ref(),
            async move {
                require_version_only_if_match(opts.if_match.as_deref())?;
                let object = self.parse_target(&target, true)?;
                let if_generation_match = opts.if_match.clone();
                let range_header = read_range_header(opts.range.as_ref())?;
                if self.auth.is_anonymous() {
                    reject_pinned_generation_conflict(&object, if_generation_match.as_deref())?;
                    let endpoint = self.config.endpoint.as_deref().unwrap_or(DEFAULT_ENDPOINT);
                    let host = endpoint
                        .strip_prefix("https://")
                        .or_else(|| endpoint.strip_prefix("http://"))
                        .unwrap_or(endpoint)
                        .trim_end_matches('/')
                        .to_string();
                    let mut url = format!(
                        "{}/{}/{}",
                        endpoint.trim_end_matches('/'),
                        urlencoding::encode(&object.bucket),
                        urlencoding::encode(&object.object),
                    );
                    let mut query: Vec<(String, String)> = Vec::new();
                    if let Some(generation) = object.generation_selector() {
                        query.push(("generation".into(), generation));
                    }
                    if !query.is_empty() {
                        let encoded: Vec<String> = query
                            .iter()
                            .map(|(k, v)| {
                                format!("{}={}", urlencoding::encode(k), urlencoding::encode(v))
                            })
                            .collect();
                        url.push('?');
                        url.push_str(&encoded.join("&"));
                    }
                    let mut extras: Vec<(String, String)> = Vec::new();
                    // XML downloads carry the generation precondition in a
                    // request header; `generation` selects an address version.
                    // The follower surfaces an initial 412 refusal as
                    // `PreconditionFailed` before returning any bytes.
                    if let Some(generation) = if_generation_match.as_ref() {
                        extras.push((GCS_IF_GENERATION_MATCH_HEADER.into(), generation.clone()));
                    }
                    if let Some(range) = range_header.clone() {
                        extras.push(("range".into(), range));
                    }
                    // Public-bucket download URL: unsigned, so it carries no
                    // credential at all.
                    return Ok(ReadResult::Redirect(read_redirect(
                        url,
                        host,
                        extras,
                        RedirectCredential::None,
                        self.config.product_token.as_deref(),
                        SystemTime::now() + Duration::from_secs(DEFAULT_EXPIRY_SECONDS),
                    )));
                }
                let source = self.auth.resolve_source()?;
                // SPI `if_match` carries a numeric GCS generation; the HTTP
                // ETag is a separate value and is not a valid pin here.
                match source {
                    CredentialSource::Anonymous => unreachable!("checked above"),
                    CredentialSource::ServiceAccount(sa) => {
                        reject_pinned_generation_conflict(&object, if_generation_match.as_deref())?;
                        let mut query: Vec<(String, String)> = Vec::new();
                        if let Some(generation) = object.generation_selector() {
                            query.push(("generation".to_string(), generation));
                        }
                        let signed_headers: Vec<(String, String)> = if_generation_match
                            .as_ref()
                            .map(|pin| (GCS_IF_GENERATION_MATCH_HEADER.into(), pin.clone()))
                            .into_iter()
                            .collect();
                        // With a content cache the signing time and lifetime
                        // are epoch-aligned so every read of one object with
                        // the same precondition within an epoch mints the
                        // identical URL and the shared cache can serve it;
                        // without one they are per request.
                        let window = ovstorage_plugin::content_cache::presign_window(
                            self.config.content_cache.as_ref(),
                            SystemTime::now(),
                            Duration::from_secs(DEFAULT_EXPIRY_SECONDS),
                        );
                        let signed = sign_url(
                            &sa,
                            V4Request {
                                method: "GET",
                                bucket: &object.bucket,
                                object: &object.object,
                                query: &query,
                                signed_headers: &signed_headers,
                                now: window.start,
                                expires_in_seconds: window.expires_in.as_secs(),
                                endpoint: self.config.endpoint.as_deref(),
                            },
                        )?;
                        let mut extras = signed_headers;
                        if let Some(range) = range_header.clone() {
                            extras.push(("range".into(), range));
                        }
                        // V4 signature over this bucket, object, method and the
                        // window above.
                        Ok(ReadResult::Redirect(read_redirect(
                            signed.url,
                            signed.host_header,
                            extras,
                            RedirectCredential::Request,
                            self.config.product_token.as_deref(),
                            window.expires_at(),
                        )))
                    }
                    // No RSA private key to V4-sign with, so these read
                    // through the plugin rather than by signed redirect.
                    CredentialSource::User(_)
                    | CredentialSource::ExternalAccount(_)
                    | CredentialSource::Impersonated(_) => {
                        let info = parse_object(&self.fetch_object(&object, false).await?)?;
                        let info = materialize_info(&target.resolved_address, info);
                        // Bind the media URL to the metadata's generation so
                        // the body and its ObjectInfo describe one version.
                        // Metadata without one (GCS always reports it; an
                        // emulator may not) falls back to the address's own
                        // `generation=` pin, else to an unpinned download, as
                        // before. This bearer-authorized download goes direct
                        // to the origin whether or not a content cache is
                        // configured, so the fallback never reaches a store.
                        let generation = info
                            .version
                            .clone()
                            .filter(|value| !value.is_empty())
                            .or_else(|| object.generation_selector());
                        if if_generation_match
                            .as_deref()
                            .zip(generation.as_deref())
                            .is_some_and(|(expected, generation)| expected != generation)
                        {
                            return Err(Error::new(
                                ErrorCode::PreconditionFailed,
                                "GCS read metadata does not match the requested generation",
                            )
                            .with_context(ErrorContext::Identity {
                                new_etag: info.etag.clone(),
                            }));
                        }
                        // Whole-object reads stream; range reads buffer.
                        if range_header.is_none() {
                            let stream = self
                                .download_stream(
                                    &object,
                                    generation.as_deref(),
                                    if_generation_match.as_deref(),
                                    stream_cancel,
                                )
                                .await?;
                            return Ok(ReadResult::Stream { stream, info });
                        }
                        let bytes = self
                            .download_bytes(
                                &object,
                                range_header.as_deref(),
                                generation.as_deref(),
                                if_generation_match.as_deref(),
                            )
                            .await?;
                        Ok(ReadResult::Bytes { bytes, info })
                    }
                }
            }
            .instrument(span),
        )
        .await
    }

    /// Buffered inline write — used by callers writing zero-byte or
    /// sub-`redirect_size_threshold` bodies, where the resumable
    /// session round-trip is pure overhead. Issues a single
    /// `uploadType=multipart` POST that bundles metadata + body.
    pub async fn write(
        &self,
        target: ResolvedTarget,
        bytes: Vec<u8>,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        reject_pinned_for_mutation(&target.resolved_address, "gcs write", PINNED_VERSION_KEYS)?;
        let span = tracing::debug_span!(
            "gcs.write",
            op = "write",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
            size_bytes = bytes.len() as u64,
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let object = self.parse_target(&target, true)?;
                self.put_object_inline(target, object, bytes, opts).await
            }
            .instrument(span),
        )
        .await
    }

    pub async fn write_redirect(
        &self,
        target: ResolvedTarget,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        reject_pinned_for_mutation(
            &target.resolved_address,
            "gcs write_redirect",
            PINNED_VERSION_KEYS,
        )?;
        let span = tracing::debug_span!(
            "gcs.write",
            op = "write",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
            size_bytes = opts.size_hint,
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                // Single-redirect follower can't emit GCS Content-Range chunk
                // framing, so unknown-size streams route via `write_stream`.
                if opts.size_hint.is_none() {
                    return Err(Error::new(
                        ErrorCode::Unsupported,
                        "GCS write_redirect requires a known size_hint; \
                     streaming uploads route through write_stream",
                    ));
                }
                let object = self.parse_target(&target, true)?;
                self.initiate_resumable_redirect(target, object, opts).await
            }
            .instrument(span),
        )
        .await
    }

    pub async fn write_stream(
        &self,
        target: ResolvedTarget,
        body: ovstorage_plugin::BodyStream,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        reject_pinned_for_mutation(
            &target.resolved_address,
            "gcs write_stream",
            PINNED_VERSION_KEYS,
        )?;
        let span = tracing::debug_span!(
            "gcs.write_stream",
            op = "write",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
            // size_bytes omitted: streaming body — unknown at entry
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let object = self.parse_target(&target, true)?;
                match self
                    .stream_resumable_upload(target, object, body, opts)
                    .await?
                {
                    WriteStep::Done(result) => Ok(result),
                    WriteStep::Redirects(_) => Err(Error::new(
                        ErrorCode::Internal,
                        "GCS write_stream produced redirects instead of WriteResult",
                    )),
                }
            }
            .instrument(span),
        )
        .await
    }

    pub async fn continue_write(
        &self,
        target: ResolvedTarget,
        redirects: WriteRedirectBatch,
        results: RedirectResultBatch,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let _ = &cancel; // no async work; nothing to interrupt.
        // Guarded like every other `continue_write`, even though this one
        // performs no outbound call: it still reports an address, and reporting
        // a pinned one it did not act on is its own defect. Leaving GCS as the
        // single unguarded adopter would also make the rule unstatable.
        reject_pinned_for_mutation(
            &target.resolved_address,
            "gcs continue_write",
            PINNED_VERSION_KEYS,
        )?;
        validate_redirect_results(&redirects, &results)?;
        if results.results.len() != 1 {
            return Err(Error::new(
                ErrorCode::Internal,
                "GCS resumable continue_write expects exactly one redirect result",
            ));
        }
        let continuation: ResumableContinuation = serde_json::from_slice(&redirects.continuation)
            .map_err(|err| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!("GCS continue_write continuation is not the expected JSON: {err}"),
            )
        })?;
        // Defence in depth, not the control. GCS's capability-bearing identity
        // is `session_url`, issued by GCS in the resumable-initiate `Location`
        // header: it names the object by itself and cannot be recomputed from
        // the address, so unlike the other adopters this plugin has nothing to
        // derive. What is left is a comparison. A direct SPI caller or an
        // unsealed host can present a genuine session for another object and
        // rewrite `target_address` to match. The broker's client-driven route
        // HMAC-binds these continuation bytes to the request address and
        // refuses that rewrite before dispatch, but the SPI provides no such
        // guarantee. This check remains because it catches a real mismatch on
        // follower and non-broker routes, and costs nothing.
        if continuation.target_address != target.resolved_address.as_str() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "GCS continue_write target address does not match the continuation",
            ));
        }
        let redirect_url = redirects
            .redirects
            .first()
            .map(|r| r.request.url.as_str())
            .unwrap_or("");
        // Exact equality on path/host: `starts_with` would let
        // `.../sessionXXX` match a sibling `.../sessionXXXextra`. Like the
        // check above this is an internal-consistency assertion. On an
        // unsealed client-driven route both sides come from the caller. The
        // broker seal authenticates the continuation's copy but not the
        // separate redirect list, so this comparison also catches a changed
        // list there.
        if trim_session_query(redirect_url) != trim_session_query(&continuation.session_url) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "GCS continue_write redirect URL does not match the continuation session URL",
            ));
        }
        let result = &results.results[0];
        // 308 Resume Incomplete on the single-PUT path means the session
        // is unfinished; do not synthesize a success.
        if result.status_code == 308 {
            return Err(Error::new(
                ErrorCode::Internal,
                "GCS continue_write received 308 Resume Incomplete from a single-PUT redirect; \
                 the resumable session was not committed",
            ));
        }
        if !is_status_success(result.status_code) {
            return Err(map_status_to_error(
                result.status_code,
                &String::from_utf8_lossy(&result.captured_body),
            ));
        }
        let object: GcsObject = serde_json::from_slice(&result.captured_body).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!(
                    "GCS resumable response was not Object JSON: {}",
                    crate::error_body::decode_failure(&err, result.captured_body.len())
                ),
            )
        })?;
        // Re-check the object the response names against the target. On a
        // follower route the captured body came from GCS and this is a genuine
        // post-commit detection; on the client-driven route the body is
        // caller-supplied, so a caller that forges it forges this check's input
        // too. Worth keeping for the honest case, worth nothing against the
        // dishonest one.
        let target_object = self.parse_target(&target, true)?;
        match object.name.as_deref() {
            Some(name) if name == target_object.object => {}
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "GCS continue_write captured Object name does not match the target",
                ));
            }
            None => {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "GCS continue_write captured Object JSON is missing the 'name' field",
                ));
            }
        }
        let parsed = parse_object(&object)?;
        // Parsed out of the response body the caller captured and handed back,
        // so the reserved attribution key inside it is the caller's shape. It
        // is put right by the host's attribution overlay, which is the one
        // place every `continue_write` result passes through; what GCS
        // *persisted* was committed server-side when the resumable session was
        // opened and the caller never held it. The generation, and so the
        // pin, is read from that same captured body and reaches only the
        // caller that supplied it.
        let info =
            materialize_written_info(&target.resolved_address, &target_object.object, parsed)?;
        Ok(WriteStep::Done(WriteResult { info }))
    }

    pub async fn delete(
        &self,
        target: ResolvedTarget,
        opts: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "gcs.delete",
            op = "delete",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                require_version_only_if_match(opts.if_match.as_deref())?;
                let object = self.parse_target(&target, true)?;
                let token = self.bearer_token().await?;
                let mut request = self
                    .http
                    .delete(self.object_url(&object.bucket, &object.object))
                    .maybe_bearer_auth(token);
                if let Some(version) = opts.if_match.as_deref() {
                    request = request.query(&[("ifGenerationMatch", version)]);
                } else if let Some(generation) = object.generation_selector() {
                    request = request.query(&[("generation", generation.as_str())]);
                }
                let response = self.send(request).await?;
                // delete is idempotent: a missing target is success.
                if response.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(());
                }
                ensure_success(response).await?;
                Ok(())
            }
            .instrument(span),
        )
        .await
    }

    /// GCS omits hashes from KMS-encrypted listing entries. Fetch them for
    /// the generation in the page so an overwrite cannot change the answer.
    async fn fill_listed_checksums(&self, info: &mut ObjectInfo) -> Result<()> {
        let pinned = info.versioned_address.as_ref().ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "GCS omitted the generation of a KMS-encrypted listing entry",
            )
        })?;
        let target = parse_gcs_address(pinned)?;
        let resource = self.fetch_object(&target, true).await?;
        let parsed = parse_object(&resource)?;
        if parsed.version != info.version || parsed.checksums.is_empty() {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "GCS did not return checksums for the listed generation",
            ));
        }
        info.checksums = parsed.checksums;
        Ok(())
    }

    /// Build the shared lazy GCS object-list page walk.
    ///
    /// Each poll past a yielded page fetches one more list response. Page
    /// conversion preserves GCS's established emission order: `items` first,
    /// followed by `prefixes`, with marker/prefix duplicates removed within
    /// that page. A converted response is the only variably-sized state held
    /// by the walk.
    async fn list_pages(
        &self,
        prefix: ResolvedTarget,
        recursive: bool,
        checksum_lookups: Option<ListChecksumLookups>,
        cancel: Option<CancellationToken>,
    ) -> Result<GcsListPageStream> {
        // Make cancellation before open observable before constructing the
        // first request. The same token is raced around every later page fetch.
        race_cancel(cancel.as_ref(), async { Ok(()) }).await?;
        let target = self.parse_target(&prefix, false)?;
        let listed_marker_name = if target.object.is_empty() {
            String::new()
        } else if target.object.ends_with('/') {
            target.object.clone()
        } else {
            format!("{}/", target.object)
        };
        let state = GcsListWalkState {
            backend: self.clone(),
            checksum_lookups,
            recursive,
            target,
            cancel,
            listed_marker_name,
            page_token: None,
            done: false,
        };

        Ok(Box::pin(futures::stream::try_unfold(
            state,
            |mut state| async move {
                if state.done {
                    return Ok(None);
                }

                let mut query: Vec<(String, String)> = Vec::new();
                if !state.target.object.is_empty() {
                    query.push((
                        "prefix".to_string(),
                        address::directory_key(&state.target.object),
                    ));
                }
                if !state.recursive {
                    query.push(("delimiter".to_string(), "/".to_string()));
                }
                if let Some(token) = state.page_token.as_ref() {
                    query.push(("pageToken".to_string(), token.clone()));
                }

                let listing = race_cancel(state.cancel.as_ref(), async {
                    let token = state.backend.bearer_token().await?;
                    let request = state
                        .backend
                        .http
                        .get(state.backend.list_url(&state.target.bucket))
                        .query(&query)
                        .maybe_bearer_auth(token);
                    let response = state.backend.send(request).await?;
                    decode_json::<GcsList>(response).await
                })
                .await?;

                let mut items = Vec::new();
                let mut marker_addresses = std::collections::HashSet::new();
                for object in &listing.items {
                    let Some(name) = object.name.as_deref() else {
                        continue;
                    };
                    if !state.listed_marker_name.is_empty() && name == state.listed_marker_name {
                        continue;
                    }
                    let is_marker = name.ends_with('/')
                        && object
                            .size
                            .as_deref()
                            .is_none_or(|raw| raw.parse::<u64>() == Ok(0));
                    if is_marker {
                        let Ok(address) =
                            address::join_relative(&state.backend.config.address_root, name)
                        else {
                            // The name cannot be spelled as a URI path, so any
                            // address built for it would resolve to a different
                            // object. Omit the entry and keep the page.
                            tracing::warn!(
                                target: "ovstorage.gcs.backend",
                                plugin = "gcs",
                                key = %name,
                                "gcs: object name is not addressable as a URI path; omitted from listing",
                            );
                            continue;
                        };
                        marker_addresses.insert(address.as_str().to_string());
                        items.push(ObjectInfo {
                            etag_strength: EtagStrength::Unspecified,
                            address,
                            kind: ObjectKind::DirectoryMarker,
                            etag: None,
                            version: None,
                            size: None,
                            mtime: None,
                            checksums: ChecksumSet::default(),
                            effective_permissions: None,
                            system_metadata: None,
                            user_metadata: None,
                            modified_by: None,
                            versioned_address: None,
                        });
                        continue;
                    }
                    let parsed = parse_object(object)?;
                    let Ok(address) =
                        address::join_relative(&state.backend.config.address_root, name)
                    else {
                        tracing::warn!(
                            target: "ovstorage.gcs.backend",
                            plugin = "gcs",
                            key = %name,
                            "gcs: object name is not addressable as a URI path; omitted from listing",
                        );
                        continue;
                    };
                    let info = materialize_versioned_info(&address, parsed)?;
                    if let Some(lookups) = &state.checksum_lookups {
                        lookups.lock().push_back(object.checksum_access());
                    }
                    items.push(info);
                }
                for prefix_value in &listing.prefixes {
                    let Ok(address) =
                        address::join_relative(&state.backend.config.address_root, prefix_value)
                    else {
                        tracing::warn!(
                            target: "ovstorage.gcs.backend",
                            plugin = "gcs",
                            key = %prefix_value,
                            "gcs: common prefix is not addressable as a URI path; omitted from listing",
                        );
                        continue;
                    };
                    if marker_addresses.contains(address.as_str()) {
                        continue;
                    }
                    items.push(inferred_directory_info(&address));
                }

                let next_page_token = listing.next_page_token.filter(|next| !next.is_empty());
                if !state.done {
                    match next_page_token.as_ref() {
                        Some(next) => state.page_token = Some(next.clone()),
                        None => state.done = true,
                    }
                }

                Ok(Some((
                    GcsListPage {
                        items,
                        next_page_token,
                    },
                    state,
                )))
            },
        )))
    }

    /// Materialize one prefix by draining the shared GCS page walk.
    ///
    /// A backend-internal convenience over the same walk `list_stream`
    /// exposes; not a Layer slot. `list_stream` is the bounded-residency
    /// surface.
    pub async fn list(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        let span = tracing::debug_span!(
            "gcs.list",
            op = "list",
            plugin = "gcs",
            object.address = %RedactedUrl(&prefix.resolved_address),
        );
        let cancel_for_race = cancel.clone();
        race_cancel(
            cancel_for_race.as_ref(),
            async move {
                let stream = self.list_stream(prefix, opts, cancel).await?;
                futures::TryStreamExt::try_collect(stream).await
            }
            .instrument(span),
        )
        .await
    }

    /// Stream a GCS listing in the service's native emission order.
    ///
    /// Non-recursive pages emit `items` before `prefixes`, which is not a
    /// global byte sort and is preserved verbatim. Recursive requests omit the
    /// delimiter, so GCS returns byte-sorted object items only, satisfying the
    /// incremental flat-fold precondition. The next page is fetched only after
    /// the consumer polls past the current page.
    pub async fn list_stream(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ovstorage_plugin::ListStream> {
        self.open_list_stream(prefix, opts, cancel, false).await
    }

    async fn open_list_stream(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
        fold_directories: bool,
    ) -> Result<ovstorage_plugin::ListStream> {
        let requested_prefix = prefix.resolved_address.clone();
        let lookups = opts
            .fields
            .contains(InfoFields::CHECKSUMS)
            .then(ListChecksumLookups::default);
        let pages = self
            .list_pages(prefix, opts.recursive, lookups.clone(), cancel.clone())
            .await?;
        let mut stream: ovstorage_plugin::ListStream = Box::pin(GcsListStream::new(
            pages,
            requested_prefix.clone(),
            cancel.clone(),
        ));
        if fold_directories {
            stream = Box::pin(IncrementalListFold::new(
                stream,
                &requested_prefix,
                false,
                opts.recursive,
            ));
        }
        if let Some(lookups) = lookups {
            let state = (stream, lookups, self.clone());
            stream = Box::pin(futures::stream::try_unfold(
                state,
                |(mut entries, lookups, backend)| async move {
                    let Some(entry) = entries.next().await else {
                        return Ok(None);
                    };
                    let mut info = entry?;
                    if info.kind.is_file() {
                        let lookup = lookups.lock().pop_front().ok_or_else(|| {
                            Error::new(ErrorCode::Internal, "missing GCS list checksum decision")
                        })?;
                        lookup.ensure_access()?;
                        if matches!(lookup, ChecksumAccess::KmsMetadata) {
                            backend.fill_listed_checksums(&mut info).await?;
                        }
                    }
                    Ok(Some((info, (entries, lookups, backend))))
                },
            ));
        }
        Ok(ovstorage_plugin::cancel_list_stream(stream, cancel))
    }

    /// Stream the retained generations of one object, newest first.
    ///
    /// `objects.list?versions=true` is keyed by prefix and pages on
    /// `nextPageToken`. The walk follows that token privately, fetching the
    /// next page only when the consumer polls past the current one, and skips
    /// entries for other names sharing the prefix.
    pub async fn list_versions(
        &self,
        target: ResolvedTarget,
        opts: ListVersionsOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ovstorage_plugin::ListStream> {
        let ListVersionsOptions {} = opts;
        race_cancel(cancel.as_ref(), async { Ok(()) }).await?;
        let object = self.parse_target(&target, true)?;
        let stream_cancel = cancel.clone();
        struct Walk {
            backend: GcsBackend,
            object: GcsObjectRef,
            requested: Url,
            cancel: Option<CancellationToken>,
            page_token: Option<String>,
            done: bool,
        }
        let walk = Walk {
            backend: self.clone(),
            object,
            requested: target.resolved_address.clone(),
            cancel,
            page_token: None,
            done: false,
        };
        // One page per poll past the current one; the page's matching
        // versions are the only variably-sized state the walk holds.
        let pages = futures::stream::try_unfold(walk, |mut walk| async move {
            if walk.done {
                return Ok(None);
            }
            let mut query: Vec<(String, String)> = vec![
                ("prefix".to_string(), walk.object.object.clone()),
                ("versions".to_string(), "true".to_string()),
            ];
            if let Some(token) = walk.page_token.as_ref() {
                query.push(("pageToken".to_string(), token.clone()));
            }
            let listing = race_cancel(walk.cancel.as_ref(), async {
                let token = walk.backend.bearer_token().await?;
                let request = walk
                    .backend
                    .http
                    .get(walk.backend.list_url(&walk.object.bucket))
                    .query(&query)
                    .maybe_bearer_auth(token);
                let response = walk.backend.send(request).await?;
                decode_json::<GcsList>(response).await
            })
            .await?;
            let mut versions = Vec::new();
            for entry in &listing.items {
                let Some(name) = entry.name.as_deref() else {
                    continue;
                };
                if name != walk.object.object {
                    continue;
                }
                let Some(generation) = entry.generation.clone() else {
                    continue;
                };
                let parsed = parse_object(entry)?;
                let address = generation_address(&walk.requested, &generation)?;
                versions.push(materialize_versioned_info(&address, parsed)?);
            }
            match listing.next_page_token {
                Some(next) if !next.is_empty() => walk.page_token = Some(next),
                _ => walk.done = true,
            }
            Ok::<_, Error>(Some((
                futures::stream::iter(versions.into_iter().map(Ok)),
                walk,
            )))
        });
        let entries = futures::TryStreamExt::try_flatten(pages);
        Ok(ovstorage_plugin::cancel_list_stream(
            Box::pin(entries),
            stream_cancel,
        ))
    }

    pub async fn get_latest_version(
        &self,
        target: ResolvedTarget,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "gcs.get_latest_version",
            op = "stat",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let object = self.parse_target(&target, true)?;
                if object.object.is_empty() {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "GCS get_latest_version at the bucket root is not supported",
                    ));
                }
                let pinned = object.generation_selector();
                let fetched = self.fetch_object(&object, false).await?;
                let parsed = parse_object(&fetched)?;
                let value = pinned.or_else(|| parsed.version.clone()).ok_or_else(|| {
                    Error::new(
                        ErrorCode::Unsupported,
                        "GCS object has no generation (bucket may not be versioned)",
                    )
                })?;
                let address = generation_address(&target.resolved_address, &value)?;
                materialize_versioned_info(&address, parsed)
            }
            .instrument(span),
        )
        .await
    }

    pub async fn watch_directory(
        &self,
        prefix: ResolvedTarget,
        opts: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendChangeStream> {
        subscription::watch_directory(self, prefix, opts, cancel).await
    }

    pub async fn create_directory(
        &self,
        target: ResolvedTarget,
        _opts: CreateDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        reject_pinned_for_mutation(
            &target.resolved_address,
            "gcs create_directory",
            PINNED_VERSION_KEYS,
        )?;
        let span = tracing::debug_span!(
            "gcs.create_directory",
            op = "write",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let directory = self.parse_target(&target, false)?;
                let marker_name = directory_marker_name(&directory.object);
                let object_ref = GcsObjectRef {
                    bucket: directory.bucket.clone(),
                    object: marker_name,
                    selector: None,
                };
                let parsed = self.put_marker(&object_ref).await?;
                // The PUT just created the zero-byte marker object,
                // so tag the returned info as `DirectoryMarker` —
                // the dispatcher's marker-folding only runs on `list`
                // and a direct create_directory caller would otherwise
                // see `ObjectKind::File` for what's actually a marker.
                let mut info = backend_item_info(parsed);
                info.kind = ObjectKind::DirectoryMarker;
                Ok(info)
            }
            .instrument(span),
        )
        .await
    }

    pub async fn delete_directory(
        &self,
        target: ResolvedTarget,
        _opts: DeleteDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        reject_pinned_for_mutation(
            &target.resolved_address,
            "gcs delete_directory",
            PINNED_VERSION_KEYS,
        )?;
        let span = tracing::debug_span!(
            "gcs.delete_directory",
            op = "delete",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                let directory = self.parse_target(&target, false)?;
                let marker_name = directory_marker_name(&directory.object);
                if self
                    .has_descendants(&directory.bucket, &marker_name)
                    .await?
                {
                    return Err(Error::new(
                        ErrorCode::DirectoryNotEmpty,
                        format!("GCS directory {} is not empty", marker_name),
                    ));
                }
                let token = self.bearer_token().await?;
                let response = self
                    .send(
                        self.http
                            .delete(self.object_url(&directory.bucket, &marker_name))
                            .maybe_bearer_auth(token),
                    )
                    .await?;
                if response.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(());
                }
                ensure_success(response).await?;
                Ok(())
            }
            .instrument(span),
        )
        .await
    }

    pub async fn copy(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        reject_pinned_for_mutation(&dest.resolved_address, "gcs copy(dst)", PINNED_VERSION_KEYS)?;
        let span = tracing::debug_span!(
            "gcs.copy",
            op = "copy",
            plugin = "gcs",
            object.address = %RedactedUrl(&dest.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                require_version_only_if_match(opts.if_source.as_deref())?;
                let src_ref = self.parse_target(&src, true)?;
                let dest_ref = self.parse_target(&dest, true)?;
                let parsed = self.rewrite_object(&src_ref, &dest_ref, &opts).await?;
                let info =
                    materialize_written_info(&dest.resolved_address, &dest_ref.object, parsed)?;
                Ok(WriteStep::Done(WriteResult { info }))
            }
            .instrument(span),
        )
        .await
    }

    pub async fn rename(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        reject_pinned_for_mutation(
            &src.resolved_address,
            "gcs rename(src)",
            PINNED_VERSION_KEYS,
        )?;
        reject_pinned_for_mutation(
            &dest.resolved_address,
            "gcs rename(dst)",
            PINNED_VERSION_KEYS,
        )?;
        let span = tracing::debug_span!(
            "gcs.rename",
            op = "rename",
            plugin = "gcs",
            object.address = %RedactedUrl(&dest.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                require_version_only_if_match(opts.if_source.as_deref())?;
                let src_ref = self.parse_target(&src, true)?;
                let dest_ref = self.parse_target(&dest, true)?;
                // GCS has no native rename: copy-then-delete with rollback
                // on delete failure to avoid orphaning the destination.
                let copy_opts = CopyOptions {
                    if_source: opts.if_source.clone(),
                    if_dest: opts.if_dest.clone(),
                    message: opts.message.clone(),
                };
                let _ = self.rewrite_object(&src_ref, &dest_ref, &copy_opts).await?;
                let token = self.bearer_token().await?;
                let mut delete_request = self
                    .http
                    .delete(self.object_url(&src_ref.bucket, &src_ref.object))
                    .maybe_bearer_auth(token);
                if let Some(version) = opts.if_source.as_deref() {
                    delete_request = delete_request.query(&[("ifGenerationMatch", version)]);
                } else if let Some(generation) = src_ref.generation_selector() {
                    delete_request = delete_request.query(&[("generation", generation.as_str())]);
                }
                let response = self.send(delete_request).await?;
                if response.status() == reqwest::StatusCode::NOT_FOUND {
                    return Ok(());
                }
                if let Err(delete_error) = ensure_success(response).await {
                    // Best-effort rollback so the caller does not see two
                    // surviving copies after the delete fails.
                    //
                    // Every step is folded into one `Result` rather than
                    // propagated with `?`: a rollback that fails on its token
                    // refresh or its transport leaves the destination standing
                    // just as surely as one that gets a non-2xx, and those are
                    // the likely companions of whatever broke the source
                    // delete. Letting either escape here would report the
                    // rollback's own error and hide the surviving copy — the
                    // exact misreport this arm exists to prevent.
                    let rollback_outcome: Result<()> = (async {
                        let token = self.bearer_token().await?;
                        let rollback_response = self
                            .send(
                                self.http
                                    .delete(self.object_url(&dest_ref.bucket, &dest_ref.object))
                                    .maybe_bearer_auth(token),
                            )
                            .await?;
                        ensure_success(rollback_response).await?;
                        Ok(())
                    })
                    .await;
                    if let Err(rollback) = rollback_outcome {
                        warn!(target: "ovstorage::gcs", "rename rollback failed: {rollback}");
                        // Rollback failed, so the destination survives
                        // alongside the source. Surfacing the delete error
                        // alone would hide that: it reads as "the rename did
                        // not happen" when a full copy is sitting at the
                        // destination.
                        return Err(Error::new(
                            ErrorCode::CommitAmbiguous,
                            format!(
                                "GCS rename copied to destination but failed to \
                                 delete source ({delete_error}), and could not \
                                 roll the destination back ({rollback})"
                            ),
                        )
                        .with_next_action(
                            "The object may exist at both addresses. Inspect \
                             both before deleting either one.",
                        ));
                    }
                    // Rollback succeeded: the destination is gone and the
                    // source is intact, so the original error describes the
                    // whole outcome.
                    return Err(delete_error);
                }
                Ok(())
            }
            .instrument(span),
        )
        .await
    }

    pub async fn update_metadata(
        &self,
        target: ResolvedTarget,
        opts: UpdateMetadataOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        reject_pinned_for_mutation(
            &target.resolved_address,
            "gcs update_metadata",
            PINNED_VERSION_KEYS,
        )?;
        let span = tracing::debug_span!(
            "gcs.update_metadata",
            op = "write",
            plugin = "gcs",
            object.address = %RedactedUrl(&target.resolved_address),
        );
        race_cancel(
            cancel.as_ref(),
            async move {
                require_version_only_if_match(opts.if_match.as_deref())?;
                let object = self.parse_target(&target, true)?;
                let metadata = update_metadata_patch_map(
                    &opts.user_metadata_set,
                    &opts.user_metadata_remove,
                    opts.message.as_deref(),
                );
                let mut body = serde_json::Map::new();
                body.insert("metadata".into(), serde_json::Value::Object(metadata));
                let token = self.bearer_token().await?;
                let mut request = self
                    .http
                    .patch(self.object_url(&object.bucket, &object.object))
                    .maybe_bearer_auth(token)
                    .json(&body);
                if let Some(generation) = object.generation_selector() {
                    request = request.query(&[("generation", generation.as_str())]);
                }
                if let Some(version) = opts.if_match.as_deref() {
                    request = request.query(&[("ifGenerationMatch", version)]);
                }
                let response = self.send(request).await?;
                let object_resource: GcsObject = decode_json(response).await?;
                Ok(backend_item_info(parse_object(&object_resource)?))
            }
            .instrument(span),
        )
        .await
    }

    pub async fn check_access(
        &self,
        target: ResolvedTarget,
        ops: AccessOps,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        race_cancel(cancel.as_ref(), async move {
            let object = self.parse_target(&target, false)?;
            let mut requested = Vec::new();
            if ops.read {
                requested.push("storage.objects.get");
            }
            if ops.write {
                requested.push("storage.objects.create");
            }
            if ops.delete {
                requested.push("storage.objects.delete");
            }
            if ops.update_metadata {
                requested.push("storage.objects.update");
            }
            if requested.is_empty() {
                return Ok(AccessDecision {
                    allowed: true,
                    denied_ops: AccessOps::default(),
                    reason: None,
                });
            }
            let url = format!(
                "{}/storage/v1/b/{}/{}",
                self.endpoint(),
                urlencoding::encode(&object.bucket),
                TEST_IAM_PERMISSIONS_PATH
            );
            let mut query: Vec<(&str, &str)> = Vec::new();
            for permission in &requested {
                query.push(("permissions", permission));
            }
            let token = self.bearer_token().await?;
            // An authorization verdict is about this principal, now. It is
            // asked of the origin directly, never through the content cache:
            // see `send_direct`.
            let request = self.http.get(url).query(&query).maybe_bearer_auth(token);
            let response = self.send_direct(request).await?;
            let body: TestIamPermissionsResponse = decode_json(response).await?;
            let allowed: std::collections::HashSet<&str> =
                body.permissions.iter().map(|p| p.as_str()).collect();
            let mut denied = AccessOps::default();
            if ops.read && !allowed.contains("storage.objects.get") {
                denied.read = true;
            }
            if ops.write && !allowed.contains("storage.objects.create") {
                denied.write = true;
            }
            if ops.delete && !allowed.contains("storage.objects.delete") {
                denied.delete = true;
            }
            if ops.update_metadata && !allowed.contains("storage.objects.update") {
                denied.update_metadata = true;
            }
            let any_denied = denied.read || denied.write || denied.delete || denied.update_metadata;
            Ok(AccessDecision {
                allowed: !any_denied,
                denied_ops: denied,
                reason: None,
            })
        })
        .await
    }
}

#[derive(Clone)]
struct GcsPartSender {
    backend: GcsBackend,
    object: GcsObjectRef,
    expected_url: Url,
    expected_headers: MediaHeaders,
    generation: Option<String>,
    if_generation_match: Option<String>,
    guard: PartGuard,
    total: u64,
}

impl GcsPartSender {
    fn allows_bearer_refresh(&self, url: &Url) -> bool {
        let Some(generation) = self.generation.as_deref().filter(|pin| !pin.is_empty()) else {
            return false;
        };
        // Google scopes a generation to the object, independent of the reader.
        // Require the settled URL to retain that pin after any redirects, and
        // each part to report the same generation.
        Presign::Gcs.owns_endpoint(url)
            && self
                .guard
                .repeat
                .as_ref()
                .is_some_and(|(name, value)| name == GENERATION_HEADER && value == generation)
            && url
                .query_pairs()
                .filter(|(name, _)| name == "generation")
                .map(|(_, value)| value)
                .eq([generation])
    }
}

impl PartSender for GcsPartSender {
    fn manages_origin_permits(&self) -> bool {
        true
    }

    fn send_part(
        &self,
        range: ByteRange,
        is_probe: bool,
    ) -> futures::future::BoxFuture<'static, Result<PartAnswer>> {
        let sender = self.clone();
        Box::pin(async move {
            let range_header = read_range_header(Some(&range))?;
            let request = parallel::outside_probe_deadline(sender.backend.media_request(
                &sender.object,
                range_header.as_deref(),
                sender.generation.as_deref(),
                sender.if_generation_match.as_deref(),
            ))
            .await?;
            let StorageResponse {
                response,
                media_headers,
            } = sender
                .backend
                .send_as(
                    sender.guard.apply(request),
                    StorageRequest::Media { is_part: true },
                )
                .await?;
            if response.status() == reqwest::StatusCode::PRECONDITION_FAILED {
                return Err(Error::new(
                    ErrorCode::ObjectModified,
                    "GCS media part precondition failed (HTTP 412)",
                ));
            }
            // The initial media response proved the object existed. A part for
            // its generation is 404 once that generation is overwritten in an
            // unversioned bucket, or deleted.
            if response.status() == reqwest::StatusCode::NOT_FOUND {
                return Err(Error::new(
                    ErrorCode::ObjectModified,
                    "GCS object was replaced or deleted during the read (HTTP 404)",
                ));
            }
            let Some(headers) = media_headers else {
                return Ok(PartAnswer::Declined);
            };
            let original_bearer = sender.expected_headers.bearer_fingerprint;
            let bearer = headers.bearer_fingerprint;
            let refreshed = original_bearer.zip(bearer).is_some_and(|(a, b)| a != b);
            let bearer_matches = original_bearer == bearer
                || (refreshed && sender.allows_bearer_refresh(response.url()));
            // A refreshed token does not mean the object changed. Unless the
            // generation pin proves the part reads the same bytes, the probe
            // declines below and a committed part fails the read as Transient,
            // so a retried read starts with the new token.
            if !is_probe && refreshed && !bearer_matches {
                return Ok(PartAnswer::Unusable(Error::new(
                    ErrorCode::Transient,
                    "GCS credentials were refreshed during the read, and this endpoint gives \
                     no generation pin that proves a part reads the same object; retry the read",
                )));
            }
            if !PartAnswer::handles_status(response.status(), is_probe) {
                let hint = parallel::retry_after(response.headers());
                return Ok(PartAnswer::HttpError(
                    media_part_error(response, &range).await,
                    hint,
                ));
            }
            // Different hop chains can settle at the same URL with different
            // bearers, even when the validators coincide.
            if !bearer_matches || !same_http_resource(&sender.expected_url, response.url()) {
                return Ok(PartAnswer::Declined);
            }
            PartAnswer::from_response(response, &range, sender.total, &sender.guard, is_probe)
        })
    }
}

/// Choose how each media part proves that it carries the initial response's bytes.
///
/// Every part repeats the media request's `generation` selector, and a GCS
/// generation names immutable bytes, so a pinned read checks that each part
/// reports that generation and sends no `If-Match`. The JSON API's media ETag
/// encodes the metageneration as well as the generation, and GCS compares an
/// `If-Match` with it verbatim. A part conditioned on the ETag would therefore
/// fail after a metadata-only update, and with HTTP 412 on every part if the
/// tag were quoted.
fn media_part_guard(
    headers: &reqwest::header::HeaderMap,
    generation: Option<&str>,
) -> Option<PartGuard> {
    // The JSON API's media ETag is bare and compared verbatim, so this
    // guard, not the generic HTTP one, decides what each part sends.
    let mut guard = PartGuard::for_provider_parts(headers)?;
    let Some(pin) = generation.filter(|pin| !pin.is_empty()) else {
        // Without a generation selector (an emulator that reports none), the
        // ETag is the only guard. Send it as the response spelled it. Keep
        // wildcard and list syntax quoted as a single entity tag.
        if let Some((name, etag)) = &guard.repeat
            && name == "etag"
            && etag != "*"
            && !etag.as_bytes().contains(&b',')
        {
            guard.precondition = Some((reqwest::header::IF_MATCH, etag.clone()));
        }
        return Some(guard);
    };
    guard.precondition = None;
    let mut reported = headers.get_all(GENERATION_HEADER).iter();
    match (reported.next(), reported.next()) {
        (Some(value), None) if value.as_bytes() == pin.as_bytes() => {
            guard.repeat = Some((GENERATION_HEADER.into(), value.clone()));
        }
        // An emulator that omits the header still has the ETag repeated.
        (None, _) => {}
        // A media response for another generation, or with conflicting
        // values, cannot vouch for the parts. Finish on the one stream.
        _ => return None,
    }
    Some(guard)
}

async fn media_part_error(mut response: reqwest::Response, range: &ByteRange) -> Error {
    let status = response.status().as_u16();
    let remaining = range.end_inclusive.expect("closed media part") - range.start + 1;
    let limit = remaining.min(provider_error::SCAN_LIMIT as u64) as usize;
    let mut body = Vec::with_capacity(limit);
    while body.len() < limit {
        let Ok(Some(chunk)) = response.chunk().await else {
            break;
        };
        let take = chunk.len().min(limit - body.len());
        body.extend_from_slice(&chunk[..take]);
    }
    map_status_to_error(status, std::str::from_utf8(&body).unwrap_or_default())
}

impl GcsBackend {
    async fn media_request(
        &self,
        object: &GcsObjectRef,
        range_header: Option<&str>,
        generation: Option<&str>,
        if_generation_match: Option<&str>,
    ) -> Result<reqwest::RequestBuilder> {
        let token = self.bearer_token().await?;
        let mut request = self
            .http
            .get(self.object_url(&object.bucket, &object.object))
            .query(&[("alt", "media")])
            .maybe_bearer_auth(token);
        if let Some(generation) = generation {
            request = request.query(&[("generation", generation)]);
        }
        if let Some(generation) = if_generation_match {
            request = request.query(&[("ifGenerationMatch", generation)]);
        }
        if let Some(range) = range_header {
            request = request.header(reqwest::header::RANGE, range);
        }
        Ok(request)
    }

    async fn download_bytes(
        &self,
        object: &GcsObjectRef,
        range_header: Option<&str>,
        generation: Option<&str>,
        if_generation_match: Option<&str>,
    ) -> Result<Vec<u8>> {
        let request = self
            .media_request(object, range_header, generation, if_generation_match)
            .await?;
        let response = self.send(request).await?;
        let response = ensure_success(response).await?;
        response.bytes().await.map(|b| b.to_vec()).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("GCS download body read failed: {err}"),
            )
        })
    }

    /// Streams the whole object, fetching guarded ranges for large media responses.
    async fn download_stream(
        &self,
        object: &GcsObjectRef,
        generation: Option<&str>,
        if_generation_match: Option<&str>,
        cancel: Option<CancellationToken>,
    ) -> Result<ovstorage_plugin::ReadStream> {
        let request = self
            .media_request(object, None, generation, if_generation_match)
            .await?;
        let StorageResponse {
            response,
            media_headers,
        } = self
            .send_as(request, StorageRequest::Media { is_part: false })
            .await?;
        let response = ensure_success(response).await?;
        let body = |response: reqwest::Response| -> ReadStream {
            Box::pin(response.bytes_stream().map(|item| {
                item.map_err(|err| {
                    Error::new(ErrorCode::Transient, format!("GCS streamed read: {err}"))
                })
            }))
        };
        if response.status() == reqwest::StatusCode::OK
            && let Some(headers) = media_headers
            && let Some(total) = response.content_length()
            && parallel::should_split(self.parallel.config(), total)
            && let Some(guard) = media_part_guard(response.headers(), generation)
        {
            let expected_url = response.url().clone();
            let verifier = StreamingVerifier::for_goog_hash(response.headers());
            let stream = parallel::parallel_read_stream(ParallelRead {
                origin: expected_url.clone(),
                first: body(response),
                span: ByteRange {
                    start: 0,
                    end_inclusive: Some(total - 1),
                },
                sender: Arc::new(GcsPartSender {
                    backend: self.clone(),
                    object: object.clone(),
                    expected_url,
                    expected_headers: headers,
                    generation: generation.map(str::to_owned),
                    if_generation_match: if_generation_match.map(str::to_owned),
                    guard,
                    total,
                }),
                limiter: self.parallel.clone(),
                max_part_resumes: MAX_MEDIA_PART_RESUMES,
            });
            let stream = verified_stream(stream, verifier);
            return Ok(parallel::cancellable_read_stream(stream, cancel));
        }
        Ok(body(response))
    }

    /// Single-shot multipart upload bundling JSON metadata + binary body.
    /// Used by the inline-write fast path for zero-byte and sub-threshold writes.
    async fn put_object_inline(
        &self,
        target: ResolvedTarget,
        object: GcsObjectRef,
        bytes: Vec<u8>,
        opts: WriteOptions,
    ) -> Result<WriteResult> {
        let token = self.bearer_token().await?;
        let mut metadata_payload = serde_json::Map::new();
        metadata_payload.insert(
            "name".into(),
            serde_json::Value::String(object.object.clone()),
        );
        let metadata_map = upload_metadata_map(&opts);
        if !metadata_map.is_empty() {
            metadata_payload.insert("metadata".into(), serde_json::Value::Object(metadata_map));
        }
        let mut query: Vec<(String, String)> = vec![
            ("uploadType".to_string(), "multipart".to_string()),
            ("name".to_string(), object.object.clone()),
        ];
        apply_write_preconditions(&mut query, &opts);

        // RFC 2046 multipart/related body: JSON metadata part, then binary body part.
        let boundary = format!("ovstorage_gcs_{}", short_random_hex());
        let metadata_json = serde_json::to_vec(&serde_json::Value::Object(metadata_payload))
            .map_err(|err| {
                Error::new(
                    ErrorCode::Internal,
                    format!("failed to encode GCS multipart metadata: {err}"),
                )
            })?;
        let mut body: Vec<u8> = Vec::with_capacity(metadata_json.len() + bytes.len() + 256);
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/json; charset=UTF-8\r\n\r\n");
        body.extend_from_slice(&metadata_json);
        body.extend_from_slice(format!("\r\n--{boundary}\r\n").as_bytes());
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(&bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let request = self
            .http
            .post(self.upload_url(&object.bucket))
            .query(&query)
            .maybe_bearer_auth(token)
            .header(
                reqwest::header::CONTENT_TYPE,
                format!("multipart/related; boundary={boundary}"),
            )
            .body(body);
        let response = ensure_success(self.send(request).await?)
            .await
            .map_err(|err| precondition_to_already_exists(err, &opts.if_dest))?;
        let object_resource: GcsObject = decode_json(response).await?;
        let parsed = parse_object(&object_resource)?;
        let info = materialize_written_info(&target.resolved_address, &object.object, parsed)?;
        Ok(WriteResult { info })
    }

    async fn initiate_resumable_redirect(
        &self,
        target: ResolvedTarget,
        object: GcsObjectRef,
        opts: WriteOptions,
    ) -> Result<WriteRedirectBatch> {
        let token = self.bearer_token().await?;
        let mut metadata_payload = serde_json::Map::new();
        metadata_payload.insert(
            "name".into(),
            serde_json::Value::String(object.object.clone()),
        );
        let metadata_map = upload_metadata_map(&opts);
        if !metadata_map.is_empty() {
            metadata_payload.insert("metadata".into(), serde_json::Value::Object(metadata_map));
        }
        let mut query: Vec<(String, String)> = vec![
            ("uploadType".to_string(), "resumable".to_string()),
            ("name".to_string(), object.object.clone()),
        ];
        apply_write_preconditions(&mut query, &opts);
        let mut request = self
            .http
            .post(self.upload_url(&object.bucket))
            .query(&query)
            .maybe_bearer_auth(token)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/json; charset=UTF-8",
            )
            .json(&serde_json::Value::Object(metadata_payload));
        if let Some(size) = opts.size_hint {
            request = request.header("X-Upload-Content-Length", size.to_string());
        }
        let response = self.send(request).await?;
        let response = ensure_success(response)
            .await
            .map_err(|err| precondition_to_already_exists(err, &opts.if_dest))?;
        let session_url = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    "GCS resumable upload response missing Location header",
                )
            })?;

        // Known size → host sets Content-Length, session commits at
        // end-of-body. Unknown → sentinel triggers chunked encoding and
        // GCS commits on end-of-stream.
        let advertised_len = opts.size_hint.unwrap_or(GCS_MAX_OBJECT_BYTES);
        let body_source = RedirectBodySource::UserBytes {
            offset: 0,
            len: advertised_len,
        };
        let request = HttpRequest {
            method: "PUT".to_string(),
            url: session_url.clone(),
            headers: ovstorage_plugin::product_identity::redirect_headers(
                self.config.product_token.as_deref(),
                vec![(
                    "content-type".to_string(),
                    "application/octet-stream".to_string(),
                )],
            ),
        };
        let scope = RedirectScope {
            physical_url_prefix: trim_session_query(&session_url),
            operations: AccessOps {
                read: false,
                write: true,
                delete: false,
                update_metadata: false,
            },
            expires_at: SystemTime::now() + Duration::from_secs(60 * 60 * 24 * 7),
            // The session URL GCS returned in `Location` authorizes uploads to
            // this one object through this one session, and nothing else the
            // connection can reach.
            credential: RedirectCredential::Request,
        };
        let result_capture = ResultCapture {
            headers: vec![
                "etag".into(),
                "x-goog-generation".into(),
                "x-goog-metageneration".into(),
                "x-goog-hash".into(),
            ],
            body_max_bytes: RESULT_CAPTURE_BODY_BYTES,
        };
        let redirect = WriteRedirect {
            request,
            body_source,
            result_capture,
            expires_at: scope.expires_at,
            scope,
            audit_id: format!("gcs-resumable-{}", short_random_hex()),
            policy_epoch: 0,
        };
        let continuation = ResumableContinuation {
            session_url,
            target_address: target.resolved_address.as_str().to_string(),
        };
        let continuation_bytes = serde_json::to_vec(&continuation).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("failed to encode GCS resumable continuation: {err}"),
            )
        })?;
        Ok(WriteRedirectBatch {
            continuation: continuation_bytes,
            redirects: vec![redirect],
        })
    }

    /// Streaming-resumable write for `Body::Stream`. Initiates a session
    /// without `X-Upload-Content-Length`, PUTs each non-final chunk
    /// 256-KiB-aligned with `Content-Range: bytes <s>-<e>/*`, and
    /// finalises with `Content-Range: bytes <s>-<e>/<total>`. Bypasses
    /// the host follower (which needs body length up front); memory is
    /// bounded by one chunk (~8 MiB).
    async fn stream_resumable_upload(
        &self,
        target: ResolvedTarget,
        object: GcsObjectRef,
        mut stream: ovstorage_plugin::BodyStream,
        opts: WriteOptions,
    ) -> Result<WriteStep> {
        const CHUNK_ALIGNMENT: usize = 256 * 1024;
        const STREAM_CHUNK_BYTES: usize = 32 * CHUNK_ALIGNMENT; // 8 MiB

        let token = self.bearer_token().await?;
        let mut metadata_payload = serde_json::Map::new();
        metadata_payload.insert(
            "name".into(),
            serde_json::Value::String(object.object.clone()),
        );
        let metadata_map = upload_metadata_map(&opts);
        if !metadata_map.is_empty() {
            metadata_payload.insert("metadata".into(), serde_json::Value::Object(metadata_map));
        }
        let mut query: Vec<(String, String)> = vec![
            ("uploadType".to_string(), "resumable".to_string()),
            ("name".to_string(), object.object.clone()),
        ];
        apply_write_preconditions(&mut query, &opts);
        let initiate = self
            .http
            .post(self.upload_url(&object.bucket))
            .query(&query)
            .maybe_bearer_auth(token)
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/json; charset=UTF-8",
            )
            .json(&serde_json::Value::Object(metadata_payload));
        let response = ensure_success(self.send(initiate).await?)
            .await
            .map_err(|err| precondition_to_already_exists(err, &opts.if_dest))?;
        let session_url = response
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.to_string())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    "GCS resumable upload response missing Location header",
                )
            })?;

        let mut buffer: Vec<u8> = Vec::with_capacity(STREAM_CHUNK_BYTES);
        let mut next_chunk: Option<Vec<u8>> = None;
        let mut bytes_uploaded: u64 = 0;

        let object_resource: GcsObject = loop {
            // Refill up to STREAM_CHUNK_BYTES; `next_chunk` carries
            // leftovers from the previous pull.
            while buffer.len() < STREAM_CHUNK_BYTES {
                let chunk = match next_chunk.take() {
                    Some(chunk) => chunk,
                    None => match stream.next() {
                        None => break,
                        Some(Ok(chunk)) => chunk,
                        Some(Err(err)) => return Err(err),
                    },
                };
                let want = STREAM_CHUNK_BYTES - buffer.len();
                if chunk.len() <= want {
                    buffer.extend_from_slice(&chunk);
                } else {
                    buffer.extend_from_slice(&chunk[..want]);
                    next_chunk = Some(chunk[want..].to_vec());
                }
            }
            let stream_drained = next_chunk.is_none() && buffer.len() < STREAM_CHUNK_BYTES;

            if stream_drained {
                // Final chunk: needs total length, any size allowed.
                let total = bytes_uploaded + buffer.len() as u64;
                let token = self.bearer_token().await?;
                let content_range = if buffer.is_empty() {
                    format!("bytes */{total}")
                } else {
                    format!(
                        "bytes {}-{}/{}",
                        bytes_uploaded,
                        bytes_uploaded + buffer.len() as u64 - 1,
                        total
                    )
                };
                let mut request = self
                    .http
                    .put(&session_url)
                    .maybe_bearer_auth(token)
                    .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                    .header("content-range", content_range);
                request = if buffer.is_empty() {
                    // Empty finalize PUT: the total was an exact multiple of
                    // the chunk size, so the last data chunk already went out
                    // as a non-final `/*` chunk and this call only carries
                    // `bytes */{total}`. reqwest/hyper omit `Content-Length`
                    // for a zero-length body, but the GCS front end rejects a
                    // bodyless PUT with `411 Length Required` — set it
                    // explicitly.
                    request
                        .header(reqwest::header::CONTENT_LENGTH, "0")
                        .body(Vec::<u8>::new())
                } else {
                    request.body(std::mem::take(&mut buffer))
                };
                // The resumable session enforces the initiation-time
                // `ifGenerationMatch` at finalize, so the no-overwrite
                // refusal surfaces here.
                let response = ensure_success(self.send(request).await?)
                    .await
                    .map_err(|err| precondition_to_already_exists(err, &opts.if_dest))?;
                break decode_json::<GcsObject>(response).await?;
            }

            // GCS rejects the session if any non-final chunk is not a
            // 256-KiB multiple; STREAM_CHUNK_BYTES = 32 * CHUNK_ALIGNMENT.
            assert_eq!(
                buffer.len(),
                STREAM_CHUNK_BYTES,
                "GCS resumable intermediate chunk must be exactly STREAM_CHUNK_BYTES",
            );
            debug_assert!(
                buffer.len().is_multiple_of(CHUNK_ALIGNMENT),
                "GCS resumable intermediate chunk must be 256 KiB-aligned",
            );
            let payload_len = buffer.len();
            let payload = std::mem::take(&mut buffer);
            buffer.reserve(STREAM_CHUNK_BYTES);
            let token = self.bearer_token().await?;
            let content_range = format!(
                "bytes {}-{}/*",
                bytes_uploaded,
                bytes_uploaded + payload_len as u64 - 1
            );
            let request = self
                .http
                .put(&session_url)
                .maybe_bearer_auth(token)
                .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
                .header("content-range", content_range)
                .body(payload);
            let response = self.send(request).await?;
            // 308 Resume Incomplete = success for an intermediate chunk.
            if response.status().as_u16() != 308 {
                return Err(precondition_to_already_exists(
                    map_status_to_error(
                        response.status().as_u16(),
                        &response.text().await.unwrap_or_default(),
                    ),
                    &opts.if_dest,
                ));
            }
            bytes_uploaded += payload_len as u64;
        };

        let parsed = parse_object(&object_resource)?;
        let info = materialize_written_info(&target.resolved_address, &object.object, parsed)?;
        Ok(WriteStep::Done(WriteResult { info }))
    }

    async fn put_marker(&self, object: &GcsObjectRef) -> Result<ParsedObject> {
        let token = self.bearer_token().await?;
        let query: Vec<(String, String)> = vec![
            ("uploadType".to_string(), "media".to_string()),
            ("name".to_string(), object.object.clone()),
        ];
        let request = self
            .http
            .post(self.upload_url(&object.bucket))
            .query(&query)
            .maybe_bearer_auth(token)
            .header(reqwest::header::CONTENT_TYPE, "application/octet-stream")
            // Directory markers are zero-byte objects. As with the empty
            // resumable-finalize PUT above, reqwest/hyper omit `Content-Length`
            // for a zero-length body and the GCS front end answers
            // `411 Length Required` to a bodyless POST — set it explicitly.
            .header(reqwest::header::CONTENT_LENGTH, "0")
            .body(Vec::<u8>::new());
        let response = self.send(request).await?;
        let object_resource: GcsObject = decode_json(response).await?;
        parse_object(&object_resource)
    }

    // True iff anything besides the marker itself exists under `prefix`.
    // Probe with maxResults=2 so a marker-only directory short-circuits.
    async fn has_descendants(&self, bucket: &str, prefix: &str) -> Result<bool> {
        let token = self.bearer_token().await?;
        let request = self
            .http
            .get(self.list_url(bucket))
            .query(&[("prefix", prefix), ("maxResults", "2")])
            .maybe_bearer_auth(token);
        let response = self.send(request).await?;
        let listing: GcsList = decode_json(response).await?;
        Ok(listing
            .items
            .iter()
            .any(|object| object.name.as_deref() != Some(prefix)))
    }

    async fn rewrite_object(
        &self,
        src: &GcsObjectRef,
        dst: &GcsObjectRef,
        opts: &CopyOptions,
    ) -> Result<ParsedObject> {
        // A rewrite body replaces the destination's editable metadata
        // wholesale, while an empty body makes GCS copy the source's. An
        // annotation therefore travels beside the source object's editable
        // fields, read first, rather than in place of them. The read and the
        // rewrite are two calls, so the rewrite is pinned to the generation
        // the read returned: a source overwritten in between then rewrites
        // the generation the body describes (or fails when that generation is
        // gone) rather than stamping the old metadata onto new bytes. A
        // caller's own pin takes precedence, and the read honours it too.
        let (message_payload, snapshot_generation) =
            match opts.message.as_deref().filter(|m| !m.is_empty()) {
                Some(message) => {
                    let source = self.fetch_object(src, false).await?;
                    let body = rewrite_metadata_body(&source, message);
                    (Some(body), source.generation)
                }
                None => (None, None),
            };
        let source_generation = src.generation_selector().or(snapshot_generation);
        let mut rewrite_token: Option<String> = None;
        loop {
            let token = self.bearer_token().await?;
            let mut request = self
                .http
                .post(self.rewrite_url(&src.bucket, &src.object, &dst.bucket, &dst.object))
                .maybe_bearer_auth(token);
            // GCS rewrite accepts target metadata only on the first call;
            // resumed calls (with rewriteToken) must keep the empty body.
            request = match (rewrite_token.as_ref(), message_payload.as_ref()) {
                (None, Some(body)) => request
                    .header(
                        reqwest::header::CONTENT_TYPE,
                        "application/json; charset=UTF-8",
                    )
                    .json(body),
                _ => request.header(reqwest::header::CONTENT_LENGTH, "0"),
            };
            if let Some(precondition) = opts.if_source.as_deref() {
                request = request.query(&[("ifSourceGenerationMatch", precondition)]);
            }
            match &opts.if_dest {
                IfDestExists::Overwrite => {}
                IfDestExists::Fail => {
                    request = request.query(&[("ifGenerationMatch", "0")]);
                }
                IfDestExists::MatchEtag(generation) => {
                    request = request.query(&[("ifGenerationMatch", generation.as_str())]);
                }
            }
            if let Some(generation) = source_generation.as_deref() {
                request = request.query(&[("sourceGeneration", generation)]);
            }
            if let Some(token) = rewrite_token.as_ref() {
                request = request.query(&[("rewriteToken", token.as_str())]);
            }
            let response = self.send(request).await?;
            let body: RewriteResponse = decode_json(response).await.map_err(|err| {
                // Rewrite's `ifGenerationMatch=0` no-overwrite refusal is the
                // exists-refusal contract on the copy/rename path;
                // with a source precondition also on the wire the 412 cannot
                // be attributed, so it keeps `PreconditionFailed`.
                if opts.if_source.is_none() {
                    precondition_to_already_exists(err, &opts.if_dest)
                } else {
                    err
                }
            })?;
            if body.done {
                let resource = body.resource.ok_or_else(|| {
                    Error::new(
                        ErrorCode::Internal,
                        "GCS rewrite reported done with no resource",
                    )
                })?;
                return parse_object(&resource);
            }
            rewrite_token = body.rewrite_token;
            if rewrite_token.is_none() {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "GCS rewrite did not finish and returned no rewriteToken",
                ));
            }
        }
    }
}

/// Continuation for a resumable session. Note what is *not* here: a derivable
/// object identity. `session_url` is issued by GCS and names the object on its
/// own, so `continue_write` cannot recompute it from the request address the
/// way the other adopters recompute a key. `target_address` is a recorded copy
/// of the address at mint time; see `continue_write` for what comparing it does
/// and does not establish.
///
/// Load-bearing context for anyone who later changes the authorization gate:
/// the session is initiated with **this backend's own GCS credential**
/// (`initiate_resumable_redirect` → `self.bearer_token()`), not the caller's, so
/// GCS never re-checks the caller against the object. The only thing standing
/// between a caller and a session for some object is the host's `Operation::Write`
/// check on `write_redirect`'s request address. Holding a genuine `session_url`
/// for an object therefore means having been authorized for that object, and the
/// rewritten-continuation residual is not a privilege escalation *because of
/// that gate* — weaken it and the residual becomes one. This also assumes the
/// GCS-issued upload id is unguessable, which is a provider property and is not
/// established anywhere in this repository.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct ResumableContinuation {
    session_url: String,
    target_address: String,
}

fn directory_marker_name(prefix: &str) -> String {
    if prefix.is_empty() {
        return "/".to_string();
    }
    if prefix.ends_with('/') {
        prefix.to_string()
    } else {
        format!("{prefix}/")
    }
}

fn relative_key_for(prefix: &str, full_name: &str) -> String {
    if prefix.is_empty() {
        return full_name.to_string();
    }
    full_name
        .strip_prefix(prefix)
        .map(|s| s.to_string())
        .unwrap_or_else(|| full_name.to_string())
}

fn generation_address(addr: &Url, generation: &str) -> Result<Url> {
    let mut base = addr.clone();
    base.set_query(None);
    base.set_fragment(None);
    address::with_query_pair(&base, "generation", generation)
}

/// Open-ended range emits `bytes=start-` so GCS returns through
/// end-of-object. Rejects inverted ranges (`end_inclusive < start`)
/// with `InvalidArgument` so an inverted slice can't panic the
/// host-side follower — a clean typed error instead of a
/// `catch_unwind`-converted `Internal`.
fn read_range_header(range: Option<&ovstorage_plugin::ByteRange>) -> Result<Option<String>> {
    let Some(r) = range else {
        return Ok(None);
    };
    if let Some(end) = r.end_inclusive
        && end < r.start
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!(
                "gcs read: inverted byte range start={} end_inclusive={}",
                r.start, end,
            ),
        ));
    }
    let end = r.end_inclusive.map(|e| e.to_string()).unwrap_or_default();
    Ok(Some(format!("bytes={}-{}", r.start, end)))
}

fn trim_session_query(url: &str) -> String {
    url.split_once('?')
        .map(|(prefix, _)| prefix.to_string())
        .unwrap_or_else(|| url.to_string())
}

/// `credential` is decided by the caller's auth branch: the public-bucket URL
/// carries nothing, the service-account URL is V4-signed over this object and
/// this method. Generation preconditions ride as a request header, signed on
/// service-account reads; `Range` and `User-Agent` stay unsigned.
fn read_redirect(
    url: String,
    host: String,
    extra_headers: Vec<(String, String)>,
    credential: RedirectCredential,
    product_token: Option<&str>,
    expires_at: SystemTime,
) -> ReadRedirect {
    let mut headers = Vec::with_capacity(2 + extra_headers.len());
    headers.push(("host".into(), host));
    headers.extend(extra_headers);
    let request = HttpRequest {
        method: "GET".to_string(),
        url: url.clone(),
        headers: ovstorage_plugin::product_identity::redirect_headers(product_token, headers),
    };
    // `x-goog-hash` is a multi-value composite (repeated headers or a
    // single comma-separated value, each tagged `crc32c=` / `md5=`).
    // The host's `StreamingVerifier` and result propagator special-case
    // it: verifier uses `content_checksum_algorithm` (crc32c — md5 is
    // weak, sha256 isn't produced by GCS), propagator lifts both values
    // into `ObjectInfo.checksums`.
    let mut checksum_headers = std::collections::HashMap::new();
    checksum_headers.insert(ChecksumAlgorithm::crc32c(), "x-goog-hash".into());
    checksum_headers.insert(ChecksumAlgorithm::md5(), "x-goog-hash".into());
    let response_parsing = ResponseParsing {
        declared_etag: None,
        // SPI `if_match` carries a numeric generation, as returned by
        // `parse_object`. The follower compares the declared Strong response
        // header against the pin before exposing body bytes. HTTP `ETag` is
        // a separate value and is not a valid generation precondition.
        etag_header: Some("x-goog-generation".into()),
        etag_strength: EtagStrength::Strong,
        version_header: Some("x-goog-generation".into()),
        size_header: Some("content-length".into()),
        mtime_header: Some("last-modified".into()),
        mtime_format: MtimeFormat::Rfc1123,
        system_metadata_headers: vec![
            "etag".into(),
            "x-goog-metageneration".into(),
            "x-goog-storage-class".into(),
            "x-goog-stored-content-encoding".into(),
            "x-goog-hash".into(),
        ],
        user_metadata_header_prefixes: vec!["x-goog-meta-".into()],
        content_checksum_header: Some("x-goog-hash".into()),
        content_checksum_algorithm: Some(ChecksumAlgorithm::crc32c()),
        checksum_headers,
    };
    let scope = RedirectScope {
        physical_url_prefix: trim_session_query(&url),
        operations: AccessOps {
            read: true,
            write: false,
            delete: false,
            update_metadata: false,
        },
        expires_at,
        credential,
    };
    ReadRedirect {
        request,
        response_parsing,
        expires_at,
        scope,
        audit_id: format!("gcs-signed-get-{}", short_random_hex()),
        policy_epoch: 0,
    }
}

/// The `metadata` object for an upload: the caller's user metadata, plus
/// `opts.message` stashed under [`MESSAGE_METADATA_KEY`] when the caller's map
/// leaves that key unset. The caller's own entry under the key stands: user
/// metadata is persisted, the per-operation annotation is droppable.
fn upload_metadata_map(opts: &WriteOptions) -> serde_json::Map<String, serde_json::Value> {
    let mut metadata_map = serde_json::Map::new();
    if let Some(user_metadata) = opts.user_metadata.as_ref() {
        for (key, value) in user_metadata {
            metadata_map.insert(key.clone(), serde_json::Value::String(value.clone()));
        }
    }
    if let Some(message) = opts.message.as_deref().filter(|m| !m.is_empty())
        && !metadata_map.contains_key(MESSAGE_METADATA_KEY)
    {
        metadata_map.insert(
            MESSAGE_METADATA_KEY.into(),
            serde_json::Value::String(message.to_string()),
        );
    }
    metadata_map
}

/// The request body of a `copy` or `rename` rewrite that carries a message.
/// A non-empty rewrite body replaces the destination's editable metadata
/// wholesale, where an empty one makes GCS copy the source's, so the body
/// carries every editable field an empty body would have copied: content
/// type, encoding, language, disposition, cache control, custom time and
/// storage class when the source has them, and the source's user metadata
/// with the annotation under [`MESSAGE_METADATA_KEY`] replacing any the
/// source carried. A copy has no caller map, so the source's keys are the
/// ones that must survive. ACLs, holds and retention are outside an empty
/// body's copy as well and stay out of this one.
fn rewrite_metadata_body(source: &GcsObject, message: &str) -> serde_json::Value {
    let mut body = serde_json::Map::new();
    for (field, value) in [
        ("contentType", &source.content_type),
        ("contentEncoding", &source.content_encoding),
        ("contentLanguage", &source.content_language),
        ("contentDisposition", &source.content_disposition),
        ("cacheControl", &source.cache_control),
        ("customTime", &source.custom_time),
        ("storageClass", &source.storage_class),
    ] {
        if let Some(value) = value {
            body.insert(field.into(), serde_json::Value::String(value.clone()));
        }
    }
    let mut metadata_map = serde_json::Map::new();
    for (key, value) in &source.metadata {
        metadata_map.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    metadata_map.insert(
        MESSAGE_METADATA_KEY.into(),
        serde_json::Value::String(message.to_string()),
    );
    body.insert("metadata".into(), serde_json::Value::Object(metadata_map));
    serde_json::Value::Object(body)
}

/// The `metadata` object of an `update_metadata` PATCH: `remove` entries as
/// JSON `null` (how the JSON API deletes a key), then `set` entries as strings,
/// so a key named in both is set, as on S3 and Azure; then `message` under
/// [`MESSAGE_METADATA_KEY`] unless `set` carries that key. A `set` entry under
/// the key stands; otherwise the message replaces whatever the object holds
/// under it, a removal of the key in the same call included.
fn update_metadata_patch_map(
    set: &HashMap<String, String>,
    remove: &[String],
    message: Option<&str>,
) -> serde_json::Map<String, serde_json::Value> {
    let mut metadata = serde_json::Map::new();
    for key in remove {
        metadata.insert(key.clone(), serde_json::Value::Null);
    }
    for (key, value) in set {
        metadata.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    if !set.contains_key(MESSAGE_METADATA_KEY)
        && let Some(message) = message.filter(|m| !m.is_empty())
    {
        metadata.insert(
            MESSAGE_METADATA_KEY.into(),
            serde_json::Value::String(message.to_string()),
        );
    }
    metadata
}

fn apply_write_preconditions(query: &mut Vec<(String, String)>, opts: &WriteOptions) {
    match &opts.if_dest {
        IfDestExists::Overwrite => {}
        IfDestExists::Fail => {
            query.push(("ifGenerationMatch".to_string(), "0".to_string()));
        }
        IfDestExists::MatchEtag(generation) => {
            query.push(("ifGenerationMatch".to_string(), generation.clone()));
        }
    }
}

fn materialize_info(addr: &Url, parsed: ParsedObject) -> ObjectInfo {
    ObjectInfo {
        etag_strength: parsed.etag_strength,
        address: addr.clone(),
        // GCS is flat; per-object infos carry no directory shape.
        kind: ObjectKind::File,
        etag: parsed.etag,
        version: parsed.version,
        size: parsed.size,
        mtime: parsed.mtime,
        checksums: parsed.checksums,
        effective_permissions: None,
        system_metadata: if parsed.system_metadata.is_empty() {
            None
        } else {
            Some(parsed.system_metadata)
        },
        user_metadata: if parsed.user_metadata.is_empty() {
            None
        } else {
            Some(parsed.user_metadata)
        },
        modified_by: None,
        versioned_address: None,
    }
}

/// [`materialize_info`] plus the generation pin, for the read-side callers
/// (`stat`, `list`, `list_versions`, `get_latest_version`). `generation`
/// rides on every object resource those calls receive, so the pin is free
/// and populated whatever the caller's `versioned_address` flag says.
/// Write and copy results go through [`materialize_written_info`].
///
/// `generation_address` rebuilds the query from the generation alone, so a
/// caller pin echoes as its canonical spelling and a `list_versions` /
/// `get_latest_version` address, already pinned, equals its own pin.
fn materialize_versioned_info(addr: &Url, parsed: ParsedObject) -> Result<ObjectInfo> {
    let versioned_address = parsed
        .version
        .as_deref()
        .map(|generation| generation_address(addr, generation))
        .transpose()?;
    Ok(ObjectInfo {
        versioned_address,
        ..materialize_info(addr, parsed)
    })
}

/// [`materialize_versioned_info`] for a write or copy result. `parsed` is the
/// object resource the insert, the resumable session's final chunk or the
/// finished rewrite answered with, so its generation names the object that
/// operation committed and the pin is the one `stat` reports for it. An
/// object whose name ends in `/` is a directory marker, which `stat` reports
/// as a directory kind without a pin.
fn materialize_written_info(
    addr: &Url,
    object_name: &str,
    parsed: ParsedObject,
) -> Result<ObjectInfo> {
    let mut info = materialize_versioned_info(addr, parsed)?;
    if object_name.ends_with('/') {
        info.versioned_address = None;
    }
    Ok(info)
}

fn inferred_directory_info(addr: &Url) -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address: addr.clone(),
        kind: ObjectKind::DirectoryInferred,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

fn backend_item_info(parsed: ParsedObject) -> BackendItemInfo {
    BackendItemInfo {
        etag_strength: parsed.etag_strength,
        // Object entries only; subdirectory entries come from common-prefix paths.
        kind: ObjectKind::File,
        etag: parsed.etag,
        version: parsed.version,
        size: parsed.size,
        mtime: parsed.mtime,
        checksums: parsed.checksums,
        effective_permissions: None,
        system_metadata: if parsed.system_metadata.is_empty() {
            None
        } else {
            Some(parsed.system_metadata)
        },
        user_metadata: if parsed.user_metadata.is_empty() {
            None
        } else {
            Some(parsed.user_metadata)
        },
        modified_by: None,
        versioned_address: None,
    }
}

/// Whose answer a response is, for the purpose of judging this connection's
/// credential on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Provenance {
    /// The storage origin evaluated the bearer this request carried.
    Origin,
    /// A redirect hop crossed host or port and took the bearer with it, so
    /// whatever answered did so to an unsigned request.
    BearerStripped,
    /// The content cache replayed a stored answer without forwarding this
    /// request, so no origin evaluated this bearer.
    CacheReplay,
}

/// Record what `response` says about `auth`'s credential.
///
/// A refusal condemns the credential for everyone signing through it, so it
/// goes to the authenticator's connection-wide epoch; an acceptance vindicates
/// only the operation that earned it, so it goes to that operation's task-local
/// sink. Anonymous connections record neither — there is no credential to
/// prove, and an unsigned 200 must not report one.
///
/// Judged from the status and headers alone, before the body is read: the
/// service has already delivered its answer at this point, and a body that
/// fails mid-stream must not discard it. Losing a REFUSAL is the dangerous
/// half — a multi-request operation whose first request was accepted and whose
/// second was refused with a truncated body would look like an operation with
/// an acceptance and no refusal.
fn note_promotion_evidence(
    auth: &Authenticator,
    provenance: Provenance,
    response: &reqwest::Response,
) {
    // An anonymous connection has no credential to prove or to condemn, so an
    // unsigned response is evidence about neither.
    if auth.is_anonymous() {
        return;
    }
    let status = response.status().as_u16();
    match provenance {
        Provenance::Origin => {}
        // Judge in NEITHER direction an answer the credential did not reach. A
        // hop that changed host or port took the `Authorization` header with it
        // and reqwest never restores it, so a chain that returns to the
        // configured endpoint still delivers a 200 fetched with no credential at
        // all — and, the other way round, a redirect target wanting its own auth
        // answers 401 to a request it was never given a bearer for. Counting
        // that as a refusal would condemn the connection on every request, which
        // is worse than the promotion it was protecting. A SAME-origin redirect
        // keeps the bearer, so its verdict is ours and is judged normally.
        Provenance::BearerStripped => {
            tracing::debug!(
                plugin = "gcs",
                status,
                "gcs: a redirect stripped this request's credential; recording no \
                 evidence in either direction"
            );
            return;
        }
        // A cache hit is a body the origin produced for some EARLIER request,
        // and nginx keys its store on method, URL and a few validators but never
        // on `Authorization`. It says the origin once accepted somebody's
        // request for these bytes, not that it accepted this credential — and
        // promotion is permanent here (`refresh` is `Unsupported`), so a hit
        // must not promote. Nor is a replayed 401 the origin refusing THIS
        // bearer. Only an answer the proxy demonstrably fetched for this request
        // is the origin's verdict; `content_cache::origin_answered` draws that
        // line.
        Provenance::CacheReplay => {
            tracing::debug!(
                plugin = "gcs",
                status,
                "gcs: the content cache replayed this response without consulting the \
                 origin; recording no evidence in either direction"
            );
            return;
        }
    }
    if promotion::vetoes_promotion(status) {
        auth.note_refusal();
        return;
    }
    if promotion::proves_credentials(status, response.headers(), || {
        auth.claim_unstamped_warning()
    }) {
        promotion::credit_operation_acceptance();
    }
}

async fn decode_json<T: for<'de> serde::Deserialize<'de>>(
    response: reqwest::Response,
) -> Result<T> {
    let response = ensure_success(response).await?;
    let body = response.text().await.map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!("GCS response body read failed: {err}"),
        )
    })?;
    serde_json::from_str(&body).map_err(|err| {
        // Only the error's classification and position are reported, never its
        // `Display`: on a type mismatch serde renders the offending value
        // verbatim (`invalid type: string "…"`), which would put a slice of the
        // provider response back into the message this module exists to keep it
        // out of.
        Error::new(
            ErrorCode::Internal,
            format!(
                "GCS response was not JSON: {}",
                crate::error_body::decode_failure(&err, body.len())
            ),
        )
    })
}

async fn decode_object(response: reqwest::Response) -> Result<GcsObject> {
    decode_json(response).await
}

async fn ensure_success(response: reqwest::Response) -> Result<reqwest::Response> {
    let status = response.status();
    if status.is_success() {
        return Ok(response);
    }
    let body = response.text().await.unwrap_or_default();
    Err(map_status_to_error(status.as_u16(), &body))
}

fn is_status_success(status_code: u16) -> bool {
    (200..300).contains(&status_code)
}

fn map_status_to_error(status: u16, body: &str) -> Error {
    // The body never reaches the message; only the allowlisted provider code does.
    let detail = provider_detail(body);
    // 401 → AuthRequired (host invalidates creds + retries once);
    // 403 → PermissionDenied (final, principal lacks IAM permission).
    if status == 401 {
        return Error::new(
            ErrorCode::AuthRequired,
            format!("GCS request requires authentication (HTTP 401): {detail}"),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("gcs_unauthorized".into()),
            expired_at: None,
        });
    }
    let code = match status {
        403 => ErrorCode::PermissionDenied,
        404 | 410 => ErrorCode::NotFound,
        409 => ErrorCode::Conflict,
        412 => ErrorCode::PreconditionFailed,
        416 => ErrorCode::InvalidArgument,
        // match-arm order matters: 408/504 + 429/503 must precede the 500..=599 catchall.
        408 | 504 => ErrorCode::DeadlineExceeded,
        429 | 503 => ErrorCode::ResourceExhausted,
        500..=599 => ErrorCode::Transient,
        status => ovstorage_plugin::http_status_error_code(status),
    };
    Error::new(code, format!("GCS returned HTTP {status}: {detail}"))
}

// SPI: a mutation with `IfDestExists::Fail` refused because the
// destination exists surfaces `AlreadyExists` (the documented contract).
// GCS signals the refusal as HTTP 412 on the `ifGenerationMatch=0`
// query, so remap here; a genuine generation precondition (`MatchEtag`)
// keeps `PreconditionFailed`. Callers whose op also carries a source
// precondition (rewrite's `ifSourceGenerationMatch`) must guard the call
// themselves — a combined 412 cannot be attributed.
fn precondition_to_already_exists(err: Error, if_dest: &IfDestExists) -> Error {
    if matches!(if_dest, IfDestExists::Fail) && err.code() == ErrorCode::PreconditionFailed {
        return Error::new(
            ErrorCode::AlreadyExists,
            format!(
                "GCS refused: destination already exists and IfDestExists::Fail was \
                 requested ({})",
                err.message()
            ),
        );
    }
    err
}

/// The `User-Agent` this plugin sends. A stack-wide product identity (when a
/// host declared one) leads the plugin's own token, so an origin's logs and
/// access policies see the product ahead of the library that carried it.
fn user_agent(product_token: Option<&str>) -> std::borrow::Cow<'static, str> {
    match product_token {
        Some(product) => format!("{product} {HTTP_USER_AGENT}").into(),
        None => HTTP_USER_AGENT.into(),
    }
}

/// The total timeout of every client this plugin builds. A redirect chain
/// shares one (`FollowOptions::client_timeout`).
pub(crate) const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

fn http_client_builder(product_token: Option<&str>) -> reqwest::ClientBuilder {
    ovstorage_http::client_builder()
        .user_agent(user_agent(product_token).into_owned())
        .timeout(HTTP_TIMEOUT)
        // The client follows nothing by itself. Every call site follows under
        // the shared rule (`ovstorage_plugin::redirect_chain`), which decides
        // hop by hop what a request carries: reqwest's own following drops
        // `Authorization` only when host or port changes, forwards every
        // other header wherever the chain goes, and never restores a
        // credential when the chain returns.
        .redirect(reqwest::redirect::Policy::none())
}

/// The direct client and, when a content cache is configured, the cache
/// client.
fn build_http_clients(
    cache: Option<&ovstorage_plugin::content_cache::ContentCache>,
    product_token: Option<&str>,
) -> Result<(reqwest::Client, Option<content_cache::CacheClient>)> {
    let http = build_control_http_client(product_token)?;
    let cache_http = cache
        .map(|cache| content_cache::CacheClient::new(http_client_builder(product_token), cache))
        .transpose()?;
    Ok((http, cache_http))
}

/// The direct client: origin certificates verified, no redirect followed by
/// the client itself, no proxy. It builds every request and carries token
/// exchanges, Pub/Sub, writes, the control-plane probes, and every read the
/// content cache does not.
fn build_control_http_client(product_token: Option<&str>) -> Result<reqwest::Client> {
    http_client_builder(product_token)
        .http1_only()
        .build()
        .map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("failed to build GCS control HTTP client: {err}"),
            )
        })
}

fn short_random_hex() -> String {
    use sha2::{Digest, Sha256};
    let now = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(now.to_le_bytes());
    let digest = hasher.finalize();
    hex::encode(&digest[..8])
}

#[derive(Clone, Debug)]
pub struct GcsConnectionConfig {
    bucket: String,
    address_root: Url,
    endpoint: Option<String>,
    pubsub_endpoint: Option<String>,
    pubsub_subscription: Option<String>,
    pubsub_pull_max: u32,
    /// Stack-wide product token (`name/version`) the host forwarded, led into
    /// the `User-Agent` of every client this connection builds and of every
    /// read or write redirect it hands the host to follow.
    product_token: Option<String>,
    content_cache: Option<ovstorage_plugin::content_cache::ContentCache>,
    parallel: ParallelReadConfig,
}

impl GcsConnectionConfig {
    fn from_request(request: &ConnectionRequest) -> Result<Self> {
        let bucket = required_text(&request.config, "bucket")?;
        validate_bucket(&bucket)?;
        let _project_id = optional_text(&request.config, "project_id")?;
        let _service_account = optional_text(&request.config, "service_account")?;
        let endpoint = optional_url(&request.config, "endpoint")?
            .map(|address| address.as_str().trim_end_matches('/').to_string());
        let pubsub_endpoint =
            optional_loopback_url(&request.config, &request.credentials, "pubsub_endpoint")?
                .map(|address| address.trim_end_matches('/').to_string());
        let pubsub_subscription = optional_text(&request.config, "pubsub_subscription")?;
        if let Some(subscription) = pubsub_subscription.as_deref() {
            validate_pubsub_subscription(subscription)?;
        }
        let pubsub_pull_max =
            optional_int(&request.config, "pubsub_pull_max", 1, 1000)?.unwrap_or(100) as u32;
        let content_cache =
            ovstorage_plugin::content_cache::ContentCache::from_config(&request.config)?;
        validate_credentials(&request.credentials)?;
        let address_root = address::parse(&format!("gs://{bucket}/"))?;
        Ok(Self {
            bucket,
            address_root,
            endpoint,
            pubsub_endpoint,
            pubsub_subscription,
            pubsub_pull_max,
            product_token: ovstorage_plugin::product_identity::product_token(&request.config),
            content_cache,
            parallel: ParallelReadConfig::from_config(&request.config)?,
        })
    }

    /// The per-bucket config the anonymous `gs://` scheme fallback
    /// synthesizes for a bucket no connection serves.
    ///
    /// It is an ordinary connection config in every respect that matters
    /// downstream — the bucket is validated exactly as a configured one is, the
    /// address root is `gs://{bucket}/`, and `parse_target` keeps its bucket
    /// pin — so the backend built from it behaves like a configured anonymous
    /// connection minus the connection. No Pub/Sub is ever attached: a
    /// fallback refuses `watch_directory` before it would need one.
    pub(crate) fn anonymous_for_bucket(bucket: &str, endpoint: Option<String>) -> Result<Self> {
        validate_bucket(bucket)?;
        let address_root = address::parse(&format!("gs://{bucket}/"))?;
        Ok(Self {
            bucket: bucket.to_string(),
            address_root,
            endpoint: endpoint.map(|address| address.trim_end_matches('/').to_string()),
            pubsub_endpoint: None,
            pubsub_subscription: None,
            pubsub_pull_max: 100,
            product_token: None,
            content_cache: None,
            parallel: ParallelReadConfig::default(),
        })
    }

    /// The same config carrying the stack product token.
    pub(crate) fn with_product_token(mut self, product_token: Option<String>) -> Self {
        self.product_token = product_token;
        self
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct GcsObjectRef {
    bucket: String,
    object: String,
    selector: Option<String>,
}

impl GcsObjectRef {
    fn generation_selector(&self) -> Option<String> {
        let selector = self.selector.as_deref()?;
        let stripped = selector.strip_prefix('?').unwrap_or(selector);
        for pair in stripped.split('&') {
            if let Some(value) = pair.strip_prefix("generation=") {
                let end = value.find('#').unwrap_or(value.len());
                return Some(value[..end].to_string());
            }
        }
        None
    }
}

fn reject_pinned_generation_conflict(object: &GcsObjectRef, if_match: Option<&str>) -> Result<()> {
    if let Some((generation, pin)) = object.generation_selector().zip(if_match)
        && generation != pin
    {
        return Err(Error::new(
            ErrorCode::PreconditionFailed,
            format!("GCS address generation {generation} does not match the read pin {pin}"),
        )
        .with_context(ErrorContext::Identity {
            new_etag: Some(generation),
        }));
    }
    Ok(())
}

fn parse_gcs_address(addr: &Url) -> Result<GcsObjectRef> {
    if addr.scheme() != "gs" {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "GCS backend requires gs:// addresses",
        ));
    }
    // The bucket is the parsed host, not a slice of the serialized authority.
    // Slicing takes userinfo and a port with it, and those are exactly the
    // components on which the backend must agree with the authorization
    // matcher: the matcher keys on `(scheme, host, port)` and ignores userinfo
    // entirely, so a backend deriving a bucket from a different set of
    // components either rejects addresses the matcher allows or serves two
    // scopes the matcher ranks apart.
    let bucket = addr.host_str().unwrap_or_default();
    if bucket.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "GCS bucket is empty",
        ));
    }
    if addr.port().is_some() {
        // A port makes two addresses distinct scopes to the matcher while
        // naming one bucket here. Refuse rather than let the two disagree: a
        // GCS address has no port to carry.
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "GCS address must not carry a port",
        ));
    }
    // The selector is the parsed query. `canonicalize` has already stripped any
    // fragment, so there is nothing left to cut the string at.
    let selector = addr.query();
    // The object name is the DECODED path. Slicing the serialized address gives
    // the wrong name: the canonical form still escapes space, controls and `%`,
    // so `gs://b/pub%20x` sliced raw asks GCS for an object named `pub%20x`.
    //
    // `key_utf8` rather than `key`: the name goes into the JSON API URL path,
    // which is a `&str`, so a name outside UTF-8 is refused rather than
    // collapsed onto a different object.
    let object = address::key_utf8(addr)?;
    validate_object_name(&object)?;
    Ok(GcsObjectRef {
        bucket: bucket.to_string(),
        object,
        selector: selector.map(str::to_string),
    })
}

fn validate_object_name(object: &str) -> Result<()> {
    if matches!(object, "." | "..") {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "GCS object name must not be exactly '.' or '..'",
        ));
    }
    Ok(())
}

fn validate_bucket(bucket: &str) -> Result<()> {
    if bucket.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "GCS bucket config must not be empty",
        ));
    }
    if bucket != bucket.trim()
        || bucket.contains(['/', '\\', '?', '#', '@'])
        || bucket.chars().any(|ch| ch.is_ascii_uppercase())
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "GCS bucket config must be a lowercase bucket name, not a URL or path",
        ));
    }
    Ok(())
}

fn validate_pubsub_subscription(subscription: &str) -> Result<()> {
    let parts: Vec<_> = subscription.split('/').collect();
    if parts.len() == 4
        && parts[0] == "projects"
        && !parts[1].is_empty()
        && parts[2] == "subscriptions"
        && !parts[3].is_empty()
    {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::InvalidArgument,
        "GCS pubsub_subscription must be projects/{project}/subscriptions/{subscription}",
    ))
}

fn validate_credentials(credentials: &SecretBundle) -> Result<()> {
    for (key, value) in &credentials.fields {
        match key.as_str() {
            "service_account_key" => {
                let bytes = match value {
                    SecretValue::Bytes(b) | SecretValue::File(b) => b.as_bytes(),
                    _ => {
                        return Err(Error::new(
                            ErrorCode::InvalidArgument,
                            "GCS credential field 'service_account_key' must be secret bytes or a file",
                        ));
                    }
                };
                // Reject malformed creds at update time, not on first token call.
                auth::parse_credentials_json(bytes)?;
            }
            "file_path" => match value {
                SecretValue::Bytes(_) | SecretValue::File(_) => {}
                _ => {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "GCS credential field 'file_path' must be a text value",
                    ));
                }
            },
            _ => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("unsupported GCS credential field '{key}'"),
                ));
            }
        }
    }
    Ok(())
}

fn required_text(config: &HashMap<String, ConfigValue>, key: &str) -> Result<String> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            Ok(value.trim().to_string())
        }
        Some(ConfigValue::String(_)) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must not be empty"),
        )),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must be text"),
        )),
        None => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("missing required GCS connection config '{key}'"),
        )),
    }
}

fn optional_text(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Option<String>> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            Ok(Some(value.trim().to_string()))
        }
        Some(ConfigValue::String(_)) | None => Ok(None),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must be text"),
        )),
    }
}

fn optional_url(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Option<Url>> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            Ok(Some(address::parse(value.trim())?))
        }
        Some(ConfigValue::String(_)) | None => Ok(None),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must be a URL string"),
        )),
    }
}

fn optional_loopback_url(
    config: &HashMap<String, ConfigValue>,
    credentials: &SecretBundle,
    key: &str,
) -> Result<Option<String>> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            if !credentials.fields.is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "GCS connection config '{key}' is only supported for anonymous loopback tests"
                    ),
                ));
            }
            let value = value.trim();
            let parsed = Url::parse(value).map_err(|err| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    format!("GCS connection config '{key}' must be an absolute URL: {err}"),
                )
            })?;
            if matches!(parsed.scheme(), "http" | "https") && url_host_is_loopback(&parsed) {
                Ok(Some(value.to_string()))
            } else {
                Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "GCS connection config '{key}' is only supported for loopback test endpoints"
                    ),
                ))
            }
        }
        Some(ConfigValue::String(_)) | None => Ok(None),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must be a URL string"),
        )),
    }
}

fn url_host_is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    host.parse::<std::net::IpAddr>()
        .map(|addr| addr.is_loopback())
        .unwrap_or(false)
}

fn optional_int(
    config: &HashMap<String, ConfigValue>,
    key: &str,
    min: i64,
    max: i64,
) -> Result<Option<i64>> {
    match config.get(key) {
        Some(ConfigValue::Int(value)) if *value >= min && *value <= max => Ok(Some(*value)),
        Some(ConfigValue::Int(_)) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must be between {min} and {max}"),
        )),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("GCS connection config '{key}' must be an integer"),
        )),
        None => Ok(None),
    }
}

fn gcs_capabilities(config: &GcsConnectionConfig) -> Capabilities {
    let supports_watch_directory = config.pubsub_subscription.is_some();
    // File entries use the default noAcl object projection and the same
    // metadata conversion as objects.get. SYSTEM_METADATA includes content-type.
    let list_entry_fields = InfoFields::SIZE
        | InfoFields::MTIME
        | InfoFields::ETAG
        | InfoFields::VERSION
        | InfoFields::SYSTEM_METADATA
        | InfoFields::USER_METADATA;
    Capabilities {
        supports_if_match_write: true,
        supports_no_overwrite_write: true,
        supports_native_metadata_patch: true,
        supports_metadata_rewrite_emulation: false,
        writes_are_atomic: true,
        supports_copy: true,
        supports_rename: true,
        supports_write: true,
        supports_write_stream: true,
        supports_write_redirect: true,
        supports_delete: true,
        supports_if_match_delete: true,
        supports_server_side_copy: true,
        supports_server_side_rename: false,
        supports_atomic_rename: false,
        has_real_directories: false,
        supports_list: true,
        wants_list_backed_stat: true,
        list_entry_fields,
        // objects.get withholds hashes when the object requires a customer-supplied key.
        stat_fields: list_entry_fields,
        supports_recursive_list: true,
        supports_create_directory: true,
        supports_delete_directory: true,
        populates_subdirectory_metadata: false,
        supports_version_listing: true,
        version_list_order: Some(VersionListOrder::Newest),
        populates_effective_permissions_on_stat: false,
        supports_access_check: true,
        supports_watch_directory,
        watch_directory_kinds: if supports_watch_directory {
            ChangeKindSet {
                created: true,
                modified: false,
                deleted: true,
                metadata_changed: true,
            }
        } else {
            ChangeKindSet::empty()
        },
        watch_directory_max_lag: supports_watch_directory.then_some(Duration::from_secs(30)),
        redirect_size_threshold: None,
    }
}

fn text_field(
    key: &str,
    display_name: &str,
    required: bool,
    example: Option<&str>,
    help: Option<&str>,
    advanced: bool,
) -> ConfigField {
    ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Text,
        required,
        default: None,
        help: help.map(str::to_string),
        example: example.map(str::to_string),
        group: Some("provider".into()),
        advanced,
    }
}

fn url_field(
    key: &str,
    display_name: &str,
    required: bool,
    example: Option<&str>,
    help: Option<&str>,
    advanced: bool,
) -> ConfigField {
    ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Url,
        required,
        default: None,
        help: help.map(str::to_string),
        example: example.map(str::to_string),
        group: Some("provider".into()),
        advanced,
    }
}

fn watch_text_field(
    key: &str,
    display_name: &str,
    example: Option<&str>,
    help: Option<&str>,
) -> ConfigField {
    ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Text,
        required: false,
        default: None,
        help: help.map(str::to_string),
        example: example.map(str::to_string),
        group: Some("watch".into()),
        advanced: true,
    }
}

fn watch_int_field(
    key: &str,
    display_name: &str,
    default: Option<i64>,
    help: Option<&str>,
    example: Option<&str>,
) -> ConfigField {
    ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Integer,
        required: false,
        default: default.map(ConfigValue::Int),
        help: help.map(str::to_string),
        example: example.map(str::to_string),
        group: Some("watch".into()),
        advanced: true,
    }
}

pub use crate::layer::GcsLayerFactory;

/// Test-only parser hook; not part of the published surface.
#[doc(hidden)]
pub fn __test_only_parse_config(
    config: &HashMap<String, ConfigValue>,
) -> Result<GcsConnectionConfig> {
    GcsConnectionConfig::from_request(&ConnectionRequest {
        backend_kind: "gcs".into(),
        config: config.clone(),
        credentials: SecretBundle::default(),
        persist: false,
        display_name: None,
    })
}

/// Test-only constructor hook; lets integration tests build a backend from a
/// parsed config and an explicit credentials bundle (typically
/// `SecretBundle::default()` for anonymous access against a fake server).
#[doc(hidden)]
pub fn __test_only_backend(
    config: GcsConnectionConfig,
    credentials: SecretBundle,
) -> Result<GcsBackend> {
    let (http, cache_http) = build_http_clients(
        config.content_cache.as_ref(),
        config.product_token.as_deref(),
    )?;
    let authenticator = Arc::new(Authenticator::new(&credentials, http.clone())?);
    Ok(GcsBackend::new(
        config,
        http,
        cache_http,
        authenticator,
        &Default::default(),
    ))
}

/// Route storage requests through a test client with fixture-specific DNS and TLS trust.
#[doc(hidden)]
pub fn __test_only_set_storage_client(backend: &mut GcsBackend, client: reqwest::Client) {
    backend.http = client;
}

/// Test-only: run `future` with `evidence` installed as the operation's
/// acceptance sink, the way `GcsLayer` does around every operation slot, so a
/// test driving `GcsBackend` directly can observe whether a response was
/// credited as the origin's acceptance of this credential.
#[doc(hidden)]
pub async fn __test_only_with_operation_evidence<T>(
    evidence: Arc<ovstorage_plugin::connection::promotion::OperationEvidence>,
    future: impl std::future::Future<Output = T>,
) -> T {
    promotion::with_operation_evidence(evidence, future).await
}

ovstorage_plugin::ovstorage_layer_plugin!(backend, GcsLayerFactory::default);

#[cfg(test)]
mod tests {
    use futures::TryStreamExt as _;

    use super::*;

    fn request(bucket: &str) -> ConnectionRequest {
        let mut config = HashMap::new();
        config.insert("bucket".into(), ConfigValue::String(bucket.into()));
        config.insert(
            "project_id".into(),
            ConfigValue::String("example-project".into()),
        );
        config.insert(
            "service_account".into(),
            ConfigValue::String("storage-reader@example-project.iam.gserviceaccount.com".into()),
        );
        config.insert(
            "endpoint".into(),
            ConfigValue::String("https://storage.googleapis.com".into()),
        );
        ConnectionRequest {
            backend_kind: "gcs".into(),
            config,
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        }
    }

    #[test]
    fn descriptor_reports_native_gcs_schema() {
        use ovstorage_plugin::BackendFactory as _;
        let descriptor = GcsLayerFactory::default().descriptor();
        assert_eq!(descriptor.kind, "gcs");
        assert_eq!(descriptor.display_name, "Google Cloud Storage");
        assert!(descriptor.accepts_connections);
        assert_eq!(
            descriptor
                .config_schema
                .iter()
                .map(|field| field.key.as_str())
                .collect::<Vec<_>>(),
            vec![
                "bucket",
                "project_id",
                "service_account",
                "endpoint",
                "pubsub_subscription",
                "pubsub_pull_max",
                "content_cache_url",
                "content_cache_tls_verify",
                "parallel_read_part_bytes",
                "parallel_read_max_in_flight",
            ]
        );
        assert_eq!(
            descriptor
                .credential_schema
                .iter()
                .map(|field| field.key.as_str())
                .collect::<Vec<_>>(),
            vec!["service_account_key", "file_path"]
        );
    }

    async fn layer_root_caps(req: &ConnectionRequest) -> ovstorage_plugin::Capabilities {
        use ovstorage_plugin::{BackendFactory as _, LayerConnectionRequest, Request, address};
        let layer = GcsLayerFactory::default()
            .create_backend("gcs", &ovstorage_plugin::LayerConfig::new(), None)
            .await
            .unwrap();
        layer
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "gcs".into(),
                    connection: req.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        layer
            .root_info_for(
                &address::parse(&format!("gs://{}/x", "asset-bucket")).unwrap(),
                &ovstorage_plugin::Extensions::new(),
                None,
            )
            .await
            .unwrap()
            .capabilities
    }

    #[tokio::test]
    async fn add_connection_reports_native_capabilities() {
        let caps = layer_root_caps(&request("asset-bucket")).await;
        assert!(caps.supports_native_metadata_patch);
        assert!(!caps.supports_watch_directory);
    }

    #[tokio::test]
    async fn add_connection_reports_watch_capabilities_when_pubsub_is_configured() {
        let mut req = request("asset-bucket");
        req.config.insert(
            "pubsub_subscription".into(),
            ConfigValue::String("projects/example/subscriptions/assets-watch".into()),
        );
        let caps = &layer_root_caps(&req).await;
        assert!(caps.supports_watch_directory);
        assert!(caps.watch_directory_kinds.created);
        assert!(!caps.watch_directory_kinds.modified);
        assert!(caps.watch_directory_kinds.deleted);
        assert!(caps.watch_directory_kinds.metadata_changed);
        assert_eq!(caps.watch_directory_max_lag, Some(Duration::from_secs(30)));
    }

    #[tokio::test]
    async fn duplicate_runtime_root_is_rejected_without_registration() {
        use ovstorage_plugin::{
            BackendFactory as _, ConnectionKey, LayerConnectionRequest, Request,
        };
        let layer = GcsLayerFactory::default()
            .create_backend("gcs", &ovstorage_plugin::LayerConfig::new(), None)
            .await
            .unwrap();
        let add = |connection: ConnectionRequest| {
            Request::new(LayerConnectionRequest {
                target: "gcs".into(),
                connection,
            })
        };
        let first = layer
            .add_connection(add(request("shared-bucket")), None)
            .await
            .unwrap();
        let err = layer
            .add_connection(add(request("shared-bucket")), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::RouteConflict);
        assert!(err.message().contains("gs://shared-bucket"), "{err:?}");
        // The refusal lands before the credential is touched: an ADC path
        // `Authenticator::new` would fail to read still reports the conflict.
        let missing_adc = tempfile::tempdir().unwrap().path().join("adc.json");
        let mut invalid_credentials = request("shared-bucket");
        invalid_credentials.credentials.fields.insert(
            "file_path".into(),
            SecretValue::Bytes(SecretBytes(missing_adc.display().to_string().into_bytes())),
        );
        let err = layer
            .add_connection(add(invalid_credentials), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::RouteConflict);
        let (snapshot, _) = layer
            .list_connections(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.connections.len(), 1);
        assert_eq!(snapshot.connections[0].id, first.id);
        let (roots, _) = layer
            .list_address_roots(&ovstorage_plugin::Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(roots.roots.len(), 1);
        assert_eq!(roots.roots[0].connection_id.as_ref(), Some(&first.id));
        layer
            .add_connection(add(request("other-bucket")), None)
            .await
            .unwrap();
        layer
            .remove_connection(
                Request::new(ConnectionKey {
                    target: "gcs".into(),
                    id: first.id,
                }),
                None,
            )
            .await
            .unwrap();
        layer
            .add_connection(add(request("shared-bucket")), None)
            .await
            .unwrap();
    }

    /// Request validation (`InvalidArgument`) runs before the root reservation
    /// (`RouteConflict`), so a malformed second add for an already-served root
    /// reports the malformed request rather than the conflict.
    #[tokio::test]
    async fn invalid_argument_precedes_route_conflict_on_duplicate_root() {
        use ovstorage_plugin::{BackendFactory as _, LayerConnectionRequest, Request};
        let layer = GcsLayerFactory::default()
            .create_backend("gcs", &ovstorage_plugin::LayerConfig::new(), None)
            .await
            .unwrap();
        let add = |connection: ConnectionRequest| {
            Request::new(LayerConnectionRequest {
                target: "gcs".into(),
                connection,
            })
        };
        layer
            .add_connection(add(request("shared-bucket")), None)
            .await
            .unwrap();
        let mut mismatched = request("shared-bucket");
        mismatched.backend_kind = "not-gcs".into();
        let err = layer
            .add_connection(add(mismatched), None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// The anonymous fallback serving a bucket is not an incumbent: the first
    /// real connection for that bucket is admitted, and a second one is not.
    #[tokio::test]
    async fn fallback_served_bucket_admits_its_first_connection() {
        use ovstorage_plugin::{BackendFactory as _, LayerConnectionRequest, Request};
        let mut config = ovstorage_plugin::LayerConfig::new();
        config.insert(
            "anonymous_fallback".into(),
            ConfigValue::Toml("anonymous_fallback = [\"gs\"]\n".into()),
        );
        let layer = GcsLayerFactory::default()
            .create_backend("gcs", &config, None)
            .await
            .unwrap();
        let add = || {
            Request::new(LayerConnectionRequest {
                target: "gcs".into(),
                connection: request("shared-bucket"),
            })
        };
        layer.add_connection(add(), None).await.unwrap();
        let err = layer.add_connection(add(), None).await.unwrap_err();
        assert_eq!(err.code(), ErrorCode::RouteConflict);
    }

    #[test]
    fn hidden_pubsub_endpoint_override_is_loopback_only() {
        let mut req = request("asset-bucket");
        req.config.insert(
            "pubsub_endpoint".into(),
            ConfigValue::String("https://pubsub.invalid.example".into()),
        );
        let err = GcsConnectionConfig::from_request(&req).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("loopback"));

        req.config.insert(
            "pubsub_endpoint".into(),
            ConfigValue::String("http://127.0.0.1:8085".into()),
        );
        let config = GcsConnectionConfig::from_request(&req).unwrap();
        assert_eq!(
            config.pubsub_endpoint.as_deref(),
            Some("http://127.0.0.1:8085")
        );

        req.credentials.fields.insert(
            "file_path".into(),
            SecretValue::Bytes(SecretBytes(b"adc.json".to_vec())),
        );
        let err = GcsConnectionConfig::from_request(&req).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        assert!(err.message().contains("anonymous"));
    }

    #[test]
    fn connection_config_parses_content_cache_settings() {
        let mut req = request("asset-bucket");
        req.config.insert(
            ovstorage_plugin::content_cache::URL_KEY.into(),
            ConfigValue::String("https://cache.example:8443".into()),
        );
        req.config.insert(
            ovstorage_plugin::content_cache::TLS_VERIFY_KEY.into(),
            ConfigValue::Bool(false),
        );

        let config = GcsConnectionConfig::from_request(&req).unwrap();
        let cache = config.content_cache.expect("content cache is configured");
        assert_eq!(cache.proxy.as_str(), "https://cache.example:8443/");
        assert!(!cache.tls_verify);
    }

    /// Only an `https` origin can take the cache route, and no test origin is
    /// one the direct client would trust, so the requests name a logical
    /// `https` origin whose port accepts and closes every connection: a
    /// request sent direct fails there at once and is counted, while the relay
    /// delivers a cache-routed one to `origin` whatever authority it names.
    #[tokio::test]
    async fn metadata_and_anonymous_media_use_the_cache_while_bearer_media_and_writes_go_direct() {
        use ovstorage_plugin_test::{
            CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer,
            request_has_header,
        };

        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::json("200 OK", "{}"));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Relay {
            upstream: origin.endpoint().to_string(),
        });
        let direct = ScriptedForwardProxy::spawn_refusing();
        let logical_origin = direct.https_endpoint();
        let mut req = request("asset-bucket");
        req.config.insert(
            "endpoint".into(),
            ConfigValue::String(logical_origin.clone()),
        );
        req.config.insert(
            ovstorage_plugin::content_cache::URL_KEY.into(),
            ConfigValue::String(proxy.endpoint().to_string()),
        );
        let config = GcsConnectionConfig::from_request(&req).unwrap();
        let (http, cache_http) = build_http_clients(
            config.content_cache.as_ref(),
            config.product_token.as_deref(),
        )
        .unwrap();
        let auth = Arc::new(Authenticator::new(&req.credentials, http.clone()).unwrap());
        let backend = GcsBackend::new(config, http, cache_http, auth, &Default::default());

        let object_path = "/storage/v1/b/asset-bucket/o/a.usd";
        let metadata_url = format!("{logical_origin}{object_path}");
        backend
            .send(backend.http.get(&metadata_url))
            .await
            .expect("metadata request succeeds through cache");
        assert_eq!(proxy.hits(), 1);
        assert_eq!(origin.hits(), 1);
        let cached = proxy.requests();
        let transmitted = format!("{}{object_path}", direct.endpoint());
        assert!(
            cached[0].starts_with(&format!("GET {transmitted} HTTP/1.1\r\n")),
            "the proxy receives the absolute-form origin URL flipped to http: {}",
            cached[0]
        );
        assert!(request_has_header(
            &cached[0],
            "Cache-Control",
            "no-cache, no-store"
        ));

        // Bearer media goes straight to the origin; anonymous media is the
        // payload the cache serves.
        let media_url = format!("{metadata_url}?alt=media&generation=42");
        backend
            .send(backend.http.get(&media_url).bearer_auth("user-token"))
            .await
            .expect_err("bearer media goes direct, where nothing answers");
        assert_eq!(proxy.hits(), 1, "bearer media never reaches the cache");
        assert_eq!(direct.accepts(), 1, "the bearer media went direct");
        backend
            .send(backend.http.get(&media_url))
            .await
            .expect("anonymous media request succeeds through cache");
        assert_eq!(proxy.hits(), 2, "anonymous media takes the cache");
        assert_eq!(origin.hits(), 2);
        assert_eq!(direct.accepts(), 1);

        let write_url =
            format!("{logical_origin}/upload/storage/v1/b/asset-bucket/o?uploadType=media");
        backend
            .send(backend.http.post(write_url).body("bytes"))
            .await
            .expect_err("the write goes direct, where nothing answers");
        assert_eq!(proxy.hits(), 2, "writes bypass the content cache");
        assert_eq!(direct.accepts(), 2, "the write went direct");

        // A plain-http origin never meets the cache, whatever the class: no
        // cache can tell it from an https origin rewritten for the proxy hop.
        let plain_metadata_url = format!("{}{object_path}", origin.endpoint());
        backend
            .send(backend.http.get(&plain_metadata_url))
            .await
            .expect("plain-http metadata succeeds direct");
        assert_eq!(proxy.hits(), 2, "plain-http metadata bypasses the cache");
        assert_eq!(origin.hits(), 3, "the origin answers it directly");
        assert!(
            !request_has_header(&origin.requests()[2], "Cache-Control", "no-cache, no-store"),
            "a direct request carries no cache directive"
        );
    }

    #[test]
    fn parser_extracts_object_path_and_selector() {
        // `address::parse` canonicalizes before this parser sees the input: dot
        // segments resolve, percent-escapes decode — so `%2F` arrives as a real
        // separator — and the fragment is gone, which is why the selector below
        // carries none. The selector is the parsed query, so it carries no
        // leading `?` either.
        let parsed = parse_gcs_address(
            &address::parse("gs://asset-bucket/a/x/../b.%2F?generation=7&x=y#frag").unwrap(),
        )
        .unwrap();
        assert_eq!(
            parsed,
            GcsObjectRef {
                bucket: "asset-bucket".into(),
                object: "a/b./".into(),
                selector: Some("generation=7&x=y".into()),
            }
        );
        assert_eq!(parsed.generation_selector().as_deref(), Some("7"));
        assert_eq!(
            address::parse("gs://asset-bucket/a//../b.%2F?generation=7&x=y#frag")
                .unwrap()
                .as_str(),
            "gs://asset-bucket/a/b./?generation=7&x=y"
        );
    }

    #[test]
    fn directory_marker_appends_trailing_slash() {
        assert_eq!(directory_marker_name(""), "/");
        assert_eq!(directory_marker_name("foo"), "foo/");
        assert_eq!(directory_marker_name("foo/"), "foo/");
    }

    #[test]
    fn materialized_generation_is_strong_and_inferred_directory_is_unspecified() {
        let object: GcsObject =
            serde_json::from_str(r#"{"name":"dir/file.txt","generation":"1700000000000001"}"#)
                .unwrap();
        let parsed = parse_object(&object).unwrap();
        let address = address::parse("gs://asset-bucket/dir/file.txt").unwrap();
        let info = materialize_info(&address, parsed);
        assert_eq!(info.etag.as_deref(), Some("1700000000000001"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);

        let parsed = parse_object(&object).unwrap();
        let item = backend_item_info(parsed);
        assert_eq!(item.etag.as_deref(), Some("1700000000000001"));
        assert_eq!(item.etag_strength, EtagStrength::Strong);

        let directory =
            inferred_directory_info(&address::parse("gs://asset-bucket/dir/sub/").unwrap());
        assert_eq!(directory.etag, None);
        assert_eq!(directory.etag_strength, EtagStrength::Unspecified);
    }

    #[test]
    fn materialize_versioned_info_pins_the_generation_and_respells_a_caller_pin() {
        let object: GcsObject =
            serde_json::from_str(r#"{"name":"dir/file.txt","generation":"42"}"#).unwrap();
        let address = address::parse("gs://asset-bucket/dir/file.txt").unwrap();
        let info = materialize_versioned_info(&address, parse_object(&object).unwrap()).unwrap();
        assert_eq!(info.address, address);
        assert_eq!(
            info.versioned_address.as_ref().map(Url::as_str),
            Some("gs://asset-bucket/dir/file.txt?generation=42")
        );

        // A caller pin is honoured by the selector and echoed as the
        // canonical spelling: the query is rebuilt from the generation
        // alone, so extra pairs and the fragment do not travel.
        let pinned =
            address::parse("gs://asset-bucket/dir/file.txt?generation=42&x=y#frag").unwrap();
        let info = materialize_versioned_info(&pinned, parse_object(&object).unwrap()).unwrap();
        assert_eq!(info.address, pinned);
        assert_eq!(
            info.versioned_address.as_ref().map(Url::as_str),
            Some("gs://asset-bucket/dir/file.txt?generation=42")
        );

        // No generation, no pin; and the bare `materialize_info`, which
        // builds the info of a streamed read, never pins even when a
        // generation is present.
        let bare: GcsObject = serde_json::from_str(r#"{"name":"dir/file.txt"}"#).unwrap();
        let info = materialize_versioned_info(&address, parse_object(&bare).unwrap()).unwrap();
        assert_eq!(info.versioned_address, None);
        let info = materialize_info(&address, parse_object(&object).unwrap());
        assert_eq!(info.version.as_deref(), Some("42"));
        assert_eq!(info.versioned_address, None);
    }

    #[test]
    fn relative_key_strips_prefix() {
        assert_eq!(relative_key_for("dir/", "dir/file.txt"), "file.txt");
        assert_eq!(relative_key_for("", "file.txt"), "file.txt");
    }

    #[test]
    fn map_status_to_error_translates_common_gcs_codes() {
        assert_eq!(map_status_to_error(404, "").code(), ErrorCode::NotFound);
        assert_eq!(map_status_to_error(410, "").code(), ErrorCode::NotFound);
        assert_eq!(
            map_status_to_error(412, "").code(),
            ErrorCode::PreconditionFailed
        );
        assert_eq!(
            map_status_to_error(416, "").code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            map_status_to_error(408, "").code(),
            ErrorCode::DeadlineExceeded
        );
        assert_eq!(
            map_status_to_error(504, "").code(),
            ErrorCode::DeadlineExceeded
        );
        assert_eq!(
            map_status_to_error(429, "").code(),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(
            map_status_to_error(503, "").code(),
            ErrorCode::ResourceExhausted
        );
        assert_eq!(map_status_to_error(500, "").code(), ErrorCode::Transient);
        assert_eq!(map_status_to_error(502, "").code(), ErrorCode::Transient);
        // Unknown client refusals are terminal; unclassified redirects remain
        // retryable according to the shared fallback.
        assert_eq!(
            map_status_to_error(418, "").code(),
            ErrorCode::InvalidArgument
        );
        assert_eq!(map_status_to_error(302, "").code(), ErrorCode::Transient);
    }

    #[test]
    fn map_status_to_error_401_is_auth_required_with_context() {
        let err = map_status_to_error(401, "token expired or revoked");
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        match err.context() {
            Some(ErrorContext::Auth {
                reason, expired_at, ..
            }) => {
                assert_eq!(reason.as_deref(), Some("gcs_unauthorized"));
                assert!(expired_at.is_none());
            }
            other => panic!("expected Auth context, got {other:?}"),
        }
    }

    #[test]
    fn map_status_to_error_403_is_permission_denied_no_context() {
        let err = map_status_to_error(403, "iam.objects.get denied");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.context().is_none());
    }

    /// A malformed provider response reports its length, not its text.
    ///
    /// The body is valid JSON with a wrongly-typed field rather than syntactic
    /// garbage: a syntax error only ever renders a position, but a type error
    /// renders the offending value (`invalid type: string "…"`), so this is the
    /// shape that can actually carry response text into the message.
    ///
    /// The planted value deliberately looks like a signature rather than a
    /// bearer token: the core redactor scrubs `Bearer …` literals, so a
    /// `Bearer`-prefixed fixture would pass on the core's behaviour even if
    /// this module interpolated the whole serde error.
    #[tokio::test]
    async fn decode_json_reports_body_length_not_body_text() {
        let body = r#"{"temporaryHold":"7hK4wQ2mZ9pR1tY6uXbN5cJfA8sVdE3o"}"#;
        let response = reqwest::Response::from(
            http::Response::builder()
                .status(200)
                .body(body.to_string())
                .expect("build response"),
        );
        let err = decode_json::<GcsObject>(response)
            .await
            .expect_err("a wrongly-typed field is an error");
        assert_eq!(err.code(), ErrorCode::Internal);
        assert!(err.message().contains(&format!("{} byte body", body.len())));
        assert!(
            !err.message().contains("7hK4wQ"),
            "response text reached the message: {}",
            err.message()
        );
        // The classification and position still make the failure diagnosable.
        assert!(err.message().contains("Data"), "{}", err.message());
    }

    fn source_object(json: serde_json::Value) -> GcsObject {
        serde_json::from_value(json).expect("a GCS object resource")
    }

    /// A copy with a message carries the source's keys beside the annotation:
    /// the rewrite body replaces the destination's metadata wholesale, so
    /// leaving them out would drop them.
    #[test]
    fn rewrite_metadata_body_carries_the_sources_keys_beside_the_message() {
        let source = source_object(serde_json::json!({"metadata": {"label": "hero"}}));
        let body = rewrite_metadata_body(&source, "copy note");
        let metadata = body["metadata"].as_object().expect("metadata object");
        assert_eq!(metadata.len(), 2);
        assert_eq!(metadata["label"], serde_json::Value::String("hero".into()));
        assert_eq!(
            metadata[MESSAGE_METADATA_KEY],
            serde_json::Value::String("copy note".into())
        );
    }

    /// The copy's annotation replaces the one the source carried; a copy has
    /// no caller map, so there is no caller entry to defer to.
    #[test]
    fn rewrite_metadata_body_replaces_the_inherited_annotation() {
        let source = source_object(serde_json::json!({
            "metadata": {"label": "hero", MESSAGE_METADATA_KEY: "old note"}
        }));
        let body = rewrite_metadata_body(&source, "copy note");
        let metadata = body["metadata"].as_object().expect("metadata object");
        assert_eq!(metadata.len(), 2);
        assert_eq!(
            metadata[MESSAGE_METADATA_KEY],
            serde_json::Value::String("copy note".into())
        );
    }

    /// The body carries every editable field an empty body would have copied,
    /// so an annotated copy keeps the source's content type, encoding,
    /// language, disposition, cache control, custom time and storage class.
    #[test]
    fn rewrite_metadata_body_carries_the_sources_editable_fields() {
        let source = source_object(serde_json::json!({
            "contentType": "text/plain",
            "contentEncoding": "gzip",
            "contentLanguage": "en",
            "contentDisposition": "attachment; filename=\"a.txt\"",
            "cacheControl": "no-store",
            "customTime": "2026-01-02T03:04:05Z",
            "storageClass": "NEARLINE",
            "temporaryHold": true,
            "metadata": {"label": "hero"}
        }));
        let body = rewrite_metadata_body(&source, "copy note");
        let fields = body.as_object().expect("body object");
        assert_eq!(fields["contentType"], "text/plain");
        assert_eq!(fields["contentEncoding"], "gzip");
        assert_eq!(fields["contentLanguage"], "en");
        assert_eq!(
            fields["contentDisposition"],
            "attachment; filename=\"a.txt\""
        );
        assert_eq!(fields["cacheControl"], "no-store");
        assert_eq!(fields["customTime"], "2026-01-02T03:04:05Z");
        assert_eq!(fields["storageClass"], "NEARLINE");
        assert!(
            !fields.contains_key("temporaryHold"),
            "holds are outside an empty body's copy and stay out of this one; got {fields:#?}"
        );
        assert_eq!(fields["metadata"]["label"], "hero");
        assert_eq!(fields["metadata"][MESSAGE_METADATA_KEY], "copy note");
    }

    /// A field the source does not carry is left out rather than sent as
    /// `null`, so a source with no custom metadata yields the single-entry
    /// body.
    #[test]
    fn rewrite_metadata_body_omits_fields_the_source_lacks() {
        let source = source_object(serde_json::json!({"name": "src.bin"}));
        let body = rewrite_metadata_body(&source, "copy note");
        let fields = body.as_object().expect("body object");
        assert_eq!(fields.len(), 1, "only the metadata member; got {fields:#?}");
        assert_eq!(fields["metadata"][MESSAGE_METADATA_KEY], "copy note");
    }

    #[test]
    fn upload_metadata_map_stashes_the_message_under_an_unset_key() {
        let mut user_metadata = HashMap::new();
        user_metadata.insert("owner".to_string(), "alice".to_string());
        let map = upload_metadata_map(&WriteOptions {
            user_metadata: Some(user_metadata),
            message: Some("commit note".into()),
            ..WriteOptions::default()
        });
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(
            map.get("owner"),
            Some(&serde_json::Value::String("alice".into()))
        );
        assert_eq!(
            map.get(MESSAGE_METADATA_KEY),
            Some(&serde_json::Value::String("commit note".into()))
        );
    }

    #[test]
    fn upload_metadata_map_keeps_the_callers_entry_under_the_key() {
        let mut user_metadata = HashMap::new();
        user_metadata.insert(MESSAGE_METADATA_KEY.to_string(), "caller".to_string());
        let map = upload_metadata_map(&WriteOptions {
            user_metadata: Some(user_metadata),
            message: Some("real".into()),
            ..WriteOptions::default()
        });
        assert_eq!(map.len(), 1, "{map:?}");
        assert_eq!(
            map.get(MESSAGE_METADATA_KEY),
            Some(&serde_json::Value::String("caller".into()))
        );
    }

    #[test]
    fn upload_metadata_map_is_empty_without_metadata_or_message() {
        for message in [None, Some(String::new())] {
            let map = upload_metadata_map(&WriteOptions {
                message: message.clone(),
                ..WriteOptions::default()
            });
            assert!(map.is_empty(), "message {message:?}: {map:?}");
        }
    }

    #[test]
    fn update_metadata_patch_map_keeps_the_callers_set_entry_over_the_message() {
        let mut set = HashMap::new();
        set.insert(MESSAGE_METADATA_KEY.to_string(), "caller".to_string());
        let map = update_metadata_patch_map(&set, &[], Some("real"));
        assert_eq!(map.len(), 1, "{map:?}");
        assert_eq!(
            map.get(MESSAGE_METADATA_KEY),
            Some(&serde_json::Value::String("caller".into()))
        );
    }

    /// A PATCH entry under the key replaces whatever the object holds there,
    /// so the message alone overwrites an earlier annotation.
    #[test]
    fn update_metadata_patch_map_sets_the_message_under_the_key() {
        let mut set = HashMap::new();
        set.insert("owner".to_string(), "alice".to_string());
        let map = update_metadata_patch_map(&set, &[], Some("real"));
        assert_eq!(map.len(), 2, "{map:?}");
        assert_eq!(
            map.get("owner"),
            Some(&serde_json::Value::String("alice".into()))
        );
        assert_eq!(
            map.get(MESSAGE_METADATA_KEY),
            Some(&serde_json::Value::String("real".into()))
        );
    }

    /// Removing the key in the same call does not keep the message off the
    /// object: the message's string entry wins over the removal's `null`.
    #[test]
    fn update_metadata_patch_map_lands_the_message_when_the_same_call_removes_the_key() {
        let map = update_metadata_patch_map(
            &HashMap::new(),
            &[MESSAGE_METADATA_KEY.to_string()],
            Some("real"),
        );
        assert_eq!(map.len(), 1, "{map:?}");
        assert_eq!(
            map.get(MESSAGE_METADATA_KEY),
            Some(&serde_json::Value::String("real".into()))
        );
    }

    /// A key named in both `set` and `remove` of one patch is set, as on S3
    /// and Azure: the `set` string outranks the removal's `null`.
    #[test]
    fn update_metadata_patch_map_sets_a_key_the_same_call_also_removes() {
        let mut set = HashMap::new();
        set.insert("tag".to_string(), "kept".to_string());
        let map = update_metadata_patch_map(&set, &["tag".to_string()], None);
        assert_eq!(map.len(), 1, "{map:?}");
        assert_eq!(
            map.get("tag"),
            Some(&serde_json::Value::String("kept".into()))
        );
    }

    #[test]
    fn update_metadata_patch_map_nulls_a_removed_key_without_a_message() {
        for message in [None, Some("")] {
            let map = update_metadata_patch_map(
                &HashMap::new(),
                &[MESSAGE_METADATA_KEY.to_string()],
                message,
            );
            assert_eq!(map.len(), 1, "message {message:?}: {map:?}");
            assert_eq!(
                map.get(MESSAGE_METADATA_KEY),
                Some(&serde_json::Value::Null),
                "message {message:?}"
            );
        }
    }

    #[test]
    fn apply_write_preconditions_emits_no_overwrite_first() {
        let mut query = Vec::new();
        let opts = WriteOptions {
            if_dest: IfDestExists::Fail,
            ..WriteOptions::default()
        };
        apply_write_preconditions(&mut query, &opts);
        assert_eq!(query, vec![("ifGenerationMatch".into(), "0".into())]);
    }

    #[test]
    fn apply_write_preconditions_threads_if_match_generation() {
        let mut query = Vec::new();
        let opts = WriteOptions {
            if_dest: IfDestExists::MatchEtag("42".into()),
            ..WriteOptions::default()
        };
        apply_write_preconditions(&mut query, &opts);
        assert_eq!(query, vec![("ifGenerationMatch".into(), "42".into())]);
    }

    #[test]
    fn read_range_header_serialises_open_and_closed_ranges() {
        let closed = read_range_header(Some(&ovstorage_plugin::ByteRange {
            start: 5,
            end_inclusive: Some(10),
        }))
        .unwrap();
        assert_eq!(closed.as_deref(), Some("bytes=5-10"));

        let open = read_range_header(Some(&ovstorage_plugin::ByteRange {
            start: 0,
            end_inclusive: None,
        }))
        .unwrap();
        assert_eq!(open.as_deref(), Some("bytes=0-"));

        assert_eq!(read_range_header(None).unwrap(), None);
    }

    #[test]
    fn read_range_header_rejects_inverted_range() {
        // An inverted range reaching a downstream slice would panic;
        // reject at construction so the caller gets InvalidArgument
        // rather than a catch_unwind-converted Internal.
        let inverted = read_range_header(Some(&ovstorage_plugin::ByteRange {
            start: 100,
            end_inclusive: Some(50),
        }))
        .expect_err("inverted range must error");
        assert_eq!(inverted.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn read_redirect_propagates_extra_headers() {
        let redirect = read_redirect(
            "https://storage.googleapis.com/b/o?X-Goog-Signature=zz".into(),
            "storage.googleapis.com".into(),
            vec![("range".into(), "bytes=0-1023".into())],
            RedirectCredential::None,
            None,
            SystemTime::now() + Duration::from_secs(DEFAULT_EXPIRY_SECONDS),
        );
        let headers = &redirect.request.headers;
        assert_eq!(headers[0].0, "host");
        assert_eq!(headers[1].0, "range");
        assert_eq!(headers[1].1, "bytes=0-1023");
    }

    async fn assert_read_redirect_generation_preconditions(service_account: bool) {
        use ovstorage_plugin_test::scripted_http::{CannedHttpResponse, ScriptedHttpServer};

        let origin = ScriptedHttpServer::spawn(CannedHttpResponse::new(
            "500 Internal Server Error",
            "unexpected request",
        ));
        let mut req = request("bkt");
        req.config.insert(
            "endpoint".into(),
            ConfigValue::String(origin.endpoint().into()),
        );
        if service_account {
            let key = serde_json::json!({
                "type": "service_account",
                "client_email": "tester@example.iam.gserviceaccount.com",
                "private_key": include_str!("../tests/synthetic_rsa_pkcs8.pem"),
                "token_uri": format!("{}/token", origin.endpoint()),
            });
            req.credentials.fields.insert(
                "service_account_key".into(),
                SecretValue::Bytes(SecretBytes(key.to_string().into_bytes())),
            );
        }
        let config = GcsConnectionConfig::from_request(&req).unwrap();
        let backend = __test_only_backend(config, req.credentials).unwrap();
        for generation in [None, Some("42"), Some("99")] {
            for pin in [None, Some("42")] {
                let selector = generation
                    .map(|g| format!("?generation={g}"))
                    .unwrap_or_default();
                let result = backend
                    .read(
                        make_target(&format!("gs://bkt/x.txt{selector}")),
                        ReadOptions {
                            if_match: pin.map(str::to_owned),
                            range: Some(ByteRange {
                                start: 1,
                                end_inclusive: Some(3),
                            }),
                            ..Default::default()
                        },
                        None,
                    )
                    .await;
                if generation
                    .zip(pin)
                    .is_some_and(|(generation, pin)| generation != pin)
                {
                    let err = result
                        .expect_err("conflicting address generation must not mint a redirect");
                    assert_eq!(err.code(), ErrorCode::PreconditionFailed);
                    assert_eq!(
                        err.context(),
                        Some(&ErrorContext::Identity {
                            new_etag: generation.map(str::to_owned),
                        })
                    );
                    assert!(err.to_string().contains("99"));
                    assert!(err.to_string().contains("42"));
                    continue;
                }
                let ReadResult::Redirect(redirect) = result.unwrap() else {
                    panic!("XML read must return a redirect");
                };
                let url = url::Url::parse(&redirect.request.url).unwrap();
                let query: HashMap<_, _> = url.query_pairs().into_owned().collect();
                assert_eq!(query.get("generation").map(String::as_str), generation);
                assert!(!query.contains_key("ifGenerationMatch"));
                assert_eq!(redirect.request.method, "GET");
                let mut expected_headers = vec![(
                    "host".into(),
                    origin.endpoint().trim_start_matches("http://").into(),
                )];
                if let Some(pin) = pin {
                    expected_headers.push((GCS_IF_GENERATION_MATCH_HEADER.into(), pin.into()));
                }
                expected_headers.push(("range".into(), "bytes=1-3".into()));
                assert_eq!(redirect.request.headers, expected_headers);
                let credential = if service_account {
                    let expected_signed_headers = if pin.is_some() {
                        "host;x-goog-if-generation-match"
                    } else {
                        "host"
                    };
                    assert_eq!(query["X-Goog-SignedHeaders"], expected_signed_headers);
                    assert_eq!(query.len(), 6 + usize::from(generation.is_some()));
                    RedirectCredential::Request
                } else {
                    assert_eq!(
                        redirect.request.url,
                        format!("{}/bkt/x.txt{selector}", origin.endpoint())
                    );
                    RedirectCredential::None
                };
                assert_eq!(redirect.scope.credential, credential);
                assert_eq!(
                    effective_redirect_credential(credential, &redirect.request.headers),
                    credential
                );
                assert!(redirect_is_delegable(credential, &redirect.request.headers));
            }
        }
        assert_eq!(
            origin.hits(),
            0,
            "redirect construction and local refusal require no HTTP requests"
        );
    }

    #[tokio::test]
    async fn anonymous_read_redirect_generation_preconditions() {
        assert_read_redirect_generation_preconditions(false).await;
    }

    #[tokio::test]
    async fn signed_read_redirect_generation_preconditions() {
        assert_read_redirect_generation_preconditions(true).await;
    }

    #[test]
    fn read_redirect_populates_x_goog_hash_checksum_parsing() {
        let redirect = read_redirect(
            "https://storage.googleapis.com/b/o?X-Goog-Signature=zz".into(),
            "storage.googleapis.com".into(),
            Vec::new(),
            RedirectCredential::None,
            None,
            SystemTime::now() + Duration::from_secs(DEFAULT_EXPIRY_SECONDS),
        );
        let parsing = &redirect.response_parsing;
        assert_eq!(
            parsing.content_checksum_header.as_deref(),
            Some("x-goog-hash"),
            "content_checksum_header must be x-goog-hash so the verifier knows to multi-value-parse"
        );
        assert_eq!(
            parsing
                .content_checksum_algorithm
                .as_ref()
                .map(|a| a.as_str()),
            Some("crc32c"),
            "verifier algorithm must be crc32c — the strongest GCS reliably ships"
        );
        assert_eq!(
            parsing
                .checksum_headers
                .get(&ChecksumAlgorithm::crc32c())
                .map(String::as_str),
            Some("x-goog-hash")
        );
        assert_eq!(
            parsing
                .checksum_headers
                .get(&ChecksumAlgorithm::md5())
                .map(String::as_str),
            Some("x-goog-hash")
        );
    }

    #[test]
    fn read_redirect_pins_etag_header_to_x_goog_generation() {
        // The non-redirect path sets `ObjectInfo.etag = generation`.
        // Redirects declare the corresponding Strong response header so the
        // follower can compare it against `if_match` before exposing bytes,
        // and returned metadata keeps the same generation-shaped validator.
        let redirect = read_redirect(
            "https://storage.googleapis.com/b/o?X-Goog-Signature=zz".into(),
            "storage.googleapis.com".into(),
            Vec::new(),
            RedirectCredential::None,
            None,
            SystemTime::now() + Duration::from_secs(DEFAULT_EXPIRY_SECONDS),
        );
        assert_eq!(
            redirect.response_parsing.etag_header.as_deref(),
            Some("x-goog-generation"),
            "redirect must declare x-goog-generation as the response validator for the read pin",
        );
        assert_eq!(
            redirect.response_parsing.etag_strength,
            EtagStrength::Strong,
            "a GCS generation promises byte identity and remains cacheable after redirect following",
        );
        // The HTTP-level ETag is retained for diagnostics under
        // system_metadata, where the non-redirect path also keeps it.
        assert!(
            redirect
                .response_parsing
                .system_metadata_headers
                .iter()
                .any(|h| h == "etag"),
            "HTTP etag must still propagate to system_metadata for diagnostic parity with parse_object",
        );
    }

    /// Both algorithms route through the same physical header so the
    /// host's multi-value extractor disambiguates by tag prefix on the
    /// wire. Full propagation lives in the host's `redirect_info_*` tests.
    #[test]
    fn read_redirect_x_goog_hash_pins_both_algorithms_to_same_header() {
        let redirect = read_redirect(
            "https://storage.googleapis.com/b/o?X-Goog-Signature=zz".into(),
            "storage.googleapis.com".into(),
            Vec::new(),
            RedirectCredential::None,
            None,
            SystemTime::now() + Duration::from_secs(DEFAULT_EXPIRY_SECONDS),
        );
        let map = &redirect.response_parsing.checksum_headers;
        let crc_header = map.get(&ChecksumAlgorithm::crc32c()).expect("crc32c entry");
        let md5_header = map.get(&ChecksumAlgorithm::md5()).expect("md5 entry");
        assert_eq!(crc_header, "x-goog-hash");
        assert_eq!(md5_header, "x-goog-hash");
    }

    #[test]
    fn test_iam_permissions_path_is_correct_gcs_endpoint() {
        // Regression pin: the JSON API *method* is named `testIamPermissions`,
        // but its REST URL path segment is `iam/testPermissions` (no `Iam`).
        // The docs page title says testIamPermissions; the request line below
        // it reads `GET .../b/<bucket>/iam/testPermissions`. The method-name
        // path 404s — caught only by the live suite, because this very
        // assertion had frozen the bug.
        // https://cloud.google.com/storage/docs/json_api/v1/buckets/testIamPermissions
        assert_eq!(TEST_IAM_PERMISSIONS_PATH, "iam/testPermissions");
        let url = format!(
            "https://storage.googleapis.com/storage/v1/b/{}/{}",
            urlencoding::encode("my-bucket"),
            TEST_IAM_PERMISSIONS_PATH
        );
        assert_eq!(
            url,
            "https://storage.googleapis.com/storage/v1/b/my-bucket/iam/testPermissions"
        );
    }

    /// Marker prefix must end with `/`, else recursive delete on
    /// `gs://b/foo` matches `foobar` / `foo.txt` siblings.
    #[test]
    fn directory_marker_prefix_never_matches_siblings_at_boundary() {
        let marker = directory_marker_name("foo");
        assert_eq!(marker, "foo/");
        assert!(!"foobar".starts_with(&marker));
        assert!(!"foo.txt".starts_with(&marker));
        assert!("foo/bar".starts_with(&marker));
    }

    /// The stack-wide product identity the host forwards under
    /// `ovstorage_product_name` / `ovstorage_product_version` is parsed onto
    /// the connection config and leads this plugin's own token in the
    /// `User-Agent` every client the connection builds sends.
    #[test]
    fn forwarded_product_identity_leads_the_user_agent() {
        // Absent a declared identity, the plugin's own token stands alone.
        assert_eq!(user_agent(None), HTTP_USER_AGENT);

        let mut req = request("bkt");
        req.config.insert(
            ovstorage_plugin::product_identity::PRODUCT_NAME_KEY.into(),
            ConfigValue::String("AcmeApp".into()),
        );
        req.config.insert(
            ovstorage_plugin::product_identity::PRODUCT_VERSION_KEY.into(),
            ConfigValue::String("4.2".into()),
        );
        let config = GcsConnectionConfig::from_request(&req).unwrap();
        assert_eq!(config.product_token.as_deref(), Some("AcmeApp/4.2"));
        assert_eq!(
            user_agent(config.product_token.as_deref()),
            format!("AcmeApp/4.2 {HTTP_USER_AGENT}")
        );
    }

    fn make_backend(bucket: &str) -> Arc<GcsBackend> {
        make_backend_at(bucket, "https://storage.googleapis.com")
    }

    fn make_backend_at(bucket: &str, endpoint: &str) -> Arc<GcsBackend> {
        let mut req = request(bucket);
        req.config
            .insert("endpoint".into(), ConfigValue::String(endpoint.to_string()));
        let config = GcsConnectionConfig::from_request(&req).unwrap();
        let (http, cache_http) = build_http_clients(
            config.content_cache.as_ref(),
            config.product_token.as_deref(),
        )
        .unwrap();
        let auth = Authenticator::new(&req.credentials, http.clone()).unwrap();
        Arc::new(GcsBackend::new(
            config,
            http,
            cache_http,
            Arc::new(auth),
            &Default::default(),
        ))
    }

    fn make_target(addr: &str) -> ResolvedTarget {
        ResolvedTarget {
            backend_id: BackendId("gcs:test".into()),
            resolved_address: address::parse(addr).unwrap(),
        }
    }

    async fn spawn_list_responses(
        bodies: Vec<String>,
    ) -> (String, Arc<std::sync::atomic::AtomicUsize>) {
        use std::collections::VecDeque;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let hits = Arc::new(AtomicUsize::new(0));
        let recorded_hits = hits.clone();
        tokio::spawn(async move {
            let mut responses: VecDeque<String> = bodies.into();
            while let Some(body) = responses.pop_front() {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut request = [0u8; 8192];
                let _ = socket.read(&mut request).await;
                recorded_hits.fetch_add(1, Ordering::SeqCst);
                let response = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n\
                     content-length: {}\r\nconnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
        });
        (endpoint, hits)
    }

    /// The slash-form object fetched by `stat` is tagged `DirectoryMarker`,
    /// and a directory kind carries no pin even though the object resource
    /// has a generation.
    #[tokio::test]
    async fn stat_directory_marker_override_clears_the_generation_pin() {
        let marker = serde_json::json!({
            "bucket": "bkt", "name": "team/", "size": "0", "etag": "m", "generation": "7"
        })
        .to_string();
        let (endpoint, _hits) = spawn_list_responses(vec![marker]).await;
        let backend = make_backend_at("bkt", &endpoint);
        let info = backend
            .stat(make_target("gs://bkt/team/"), StatOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(info.kind, ObjectKind::DirectoryMarker);
        assert_eq!(info.version.as_deref(), Some("7"));
        assert_eq!(info.versioned_address, None);
    }

    #[tokio::test]
    async fn list_stream_matches_buffered_fold_and_fetches_pages_on_demand() {
        use std::sync::atomic::Ordering;

        let first_page = serde_json::json!({
            "items": [
                {"bucket": "bkt", "name": "team/", "size": "0", "etag": "m"},
                {"bucket": "bkt", "name": "team/file.txt", "size": "5", "etag": "f"}
            ],
            "prefixes": ["docs/"],
            "nextPageToken": "NEXT"
        })
        .to_string();
        let second_page = serde_json::json!({
            "items": [
                {"bucket": "bkt", "name": "z.txt", "size": "1", "etag": "z"}
            ]
        })
        .to_string();
        let (endpoint, hits) = spawn_list_responses(vec![
            first_page.clone(),
            second_page.clone(),
            first_page,
            second_page,
        ])
        .await;
        let backend = make_backend_at("bkt", &endpoint);
        let prefix = address::parse("gs://bkt/").unwrap();

        let buffered = backend
            .list(make_target(prefix.as_str()), ListOptions::default(), None)
            .await
            .unwrap();
        let buffered = fold_markers_and_infer_subdir_kinds(&prefix, buffered, false, false);
        assert_eq!(hits.load(Ordering::SeqCst), 2);

        let stream = backend
            .list_stream(make_target(prefix.as_str()), ListOptions::default(), None)
            .await
            .unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            2,
            "opening the stream must not fetch its first page"
        );
        let mut stream = Box::pin(IncrementalListFold::new(stream, &prefix, false, false));
        let first = stream.next().await.unwrap().unwrap();
        assert_eq!(first.address.as_str(), "gs://bkt/team/");
        assert_eq!(hits.load(Ordering::SeqCst), 3);

        let mut streamed = vec![first];
        while let Some(item) = stream.next().await {
            streamed.push(item.unwrap());
        }
        assert_eq!(streamed, buffered);
        assert_eq!(hits.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn list_stream_deduplicates_marker_and_common_prefix_across_page_boundary() {
        use std::sync::atomic::Ordering;

        let marker_page = serde_json::json!({
            "items": [
                {"bucket": "bkt", "name": "docs/", "size": "0", "etag": "marker"}
            ],
            "nextPageToken": "NEXT"
        })
        .to_string();
        let prefix_page = serde_json::json!({
            "items": [
                {"bucket": "bkt", "name": "z.txt", "size": "1", "etag": "z"}
            ],
            "prefixes": ["docs/"]
        })
        .to_string();
        let (endpoint, hits) = spawn_list_responses(vec![marker_page, prefix_page]).await;
        let backend = make_backend_at("bkt", &endpoint);

        let streamed = backend
            .list_stream(make_target("gs://bkt/"), ListOptions::default(), None)
            .await
            .expect("open list stream")
            .try_collect::<Vec<_>>()
            .await
            .expect("drain list stream");

        assert_eq!(hits.load(Ordering::SeqCst), 2);
        assert_eq!(
            streamed
                .iter()
                .filter(|item| item.address.as_str() == "gs://bkt/docs/")
                .count(),
            1,
            "the concrete marker must suppress the matching next-page prefix"
        );
        assert_eq!(streamed[0].kind, ObjectKind::DirectoryMarker);
        assert_eq!(streamed[1].address.as_str(), "gs://bkt/z.txt");
    }

    #[tokio::test]
    async fn list_stream_cancellation_while_draining_final_page_is_terminal() {
        use std::sync::atomic::Ordering;

        let page = serde_json::json!({
            "items": [
                {"bucket": "bkt", "name": "one.txt", "size": "1", "etag": "one"},
                {"bucket": "bkt", "name": "two.txt", "size": "1", "etag": "two"}
            ]
        })
        .to_string();
        let (endpoint, hits) = spawn_list_responses(vec![page]).await;
        let backend = make_backend_at("bkt", &endpoint);
        let cancel = CancellationToken::new();
        let mut stream = backend
            .list_stream(
                make_target("gs://bkt/"),
                ListOptions::default(),
                Some(cancel.clone()),
            )
            .await
            .expect("open list stream");

        let first = stream
            .next()
            .await
            .expect("first item")
            .expect("first item succeeds");
        assert_eq!(first.address.as_str(), "gs://bkt/one.txt");
        cancel.cancel();
        let error = stream
            .next()
            .await
            .expect("terminal cancellation")
            .expect_err("cancelled stream must not drain the fetched page");
        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(stream.next().await.is_none());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }

    fn write_redirect_batch_with(
        continuation: &ResumableContinuation,
        url: &str,
    ) -> WriteRedirectBatch {
        let now = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let request_obj = HttpRequest {
            method: "PUT".into(),
            url: url.into(),
            headers: Vec::new(),
        };
        let scope = RedirectScope {
            physical_url_prefix: trim_session_query(url),
            operations: AccessOps {
                read: false,
                write: true,
                delete: false,
                update_metadata: false,
            },
            expires_at: now,
            credential: RedirectCredential::None,
        };
        let redirect = WriteRedirect {
            request: request_obj,
            body_source: RedirectBodySource::UserBytes { offset: 0, len: 0 },
            result_capture: ResultCapture {
                headers: Vec::new(),
                body_max_bytes: 1024,
            },
            expires_at: now,
            scope,
            audit_id: "test".into(),
            policy_epoch: 0,
        };
        WriteRedirectBatch {
            continuation: serde_json::to_vec(continuation).unwrap(),
            redirects: vec![redirect],
        }
    }

    #[tokio::test]
    async fn continue_write_rejects_a_continuation_recording_another_address() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/wrong-target".into(),
        };
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// Guarded like every other `continue_write` in the tree, even though this
    /// one performs no outbound call — it still reports an address.
    #[tokio::test]
    async fn continue_write_refuses_a_version_pinned_address() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let err = backend
            .continue_write(
                make_target("gs://asset-bucket/file.txt?generation=123"),
                batch,
                results,
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// The substitution attack this PR closes elsewhere is closed here too, and
    /// this is the test that settles it rather than an argument.
    ///
    /// A caller holds a **genuine, internally consistent** continuation for
    /// `other.txt`: `target_address` is exactly what `write_redirect` mints
    /// (`target.resolved_address.as_str()`, `lib.rs:1623-1626`), `session_url`
    /// is the session GCS issued for that object, and the redirect batch echoes
    /// that same session. Nothing is edited. It is presented against the
    /// authorized request address `file.txt`.
    ///
    /// It is refused, because the recorded address is compared against
    /// `target.resolved_address` — the authorized address the request arrived
    /// with — and not against another field of the same blob. Substituting an
    /// untouched continuation therefore does not work on GCS.
    ///
    /// Verified by control: deleting that one comparison makes this test fail.
    /// The captured body is forged to name the *authorized* object precisely so
    /// the comparison is what does the refusing — with an honest body naming
    /// `other.txt`, the later response `name` re-check refuses it instead and
    /// the test passes whether or not the address comparison exists.
    ///
    /// What *does* get through is substitution **plus modification**: rewriting
    /// `target_address` to the authorized address, which
    /// `continue_write_cannot_detect_a_fully_rewritten_continuation` pins. The
    /// two tests together state the plugin boundary exactly — this plugin stops
    /// the unforgeable-substitution case and not the forged one, because the
    /// SPI does not make the blob tamper-evident. The broker's client-driven
    /// route adds an address-bound HMAC seal and refuses the forged case before
    /// this plugin runs.
    #[tokio::test]
    async fn continue_write_refuses_a_genuine_unmodified_continuation_for_another_object() {
        let backend = make_backend("asset-bucket");
        let minted_for = make_target("gs://asset-bucket/other.txt");
        // Exactly the expression `write_redirect` uses at mint time.
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=other"
                    .into(),
            target_address: minted_for.resolved_address.as_str().to_string(),
        };
        // Self-consistent: the batch echoes the session the continuation names.
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                // Forged to name the authorized object, which is what an
                // attacker would do — that is what isolates the address
                // comparison as the check doing the work. An honest body naming
                // `other.txt` would be caught later by the response re-check
                // instead, and the test would pass for the wrong reason.
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let err = backend
            .continue_write(
                make_target("gs://asset-bucket/file.txt"),
                batch,
                results,
                None,
            )
            .await
            .expect_err("an unmodified continuation for another object must be refused");
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// Plugin-level characterization, not a broker-route guarantee: the case
    /// this plugin cannot close when called directly or through an unsealed
    /// host. The broker's client-driven route rejects the rewritten
    /// continuation at its boundary before dispatch.
    ///
    /// A caller holding a genuine resumable session for `other.txt` presents it
    /// against the authorized address `file.txt`, having rewritten the recorded
    /// `target_address` to match and supplied a captured body naming `file.txt`.
    /// Every check in `continue_write` then compares caller-supplied data
    /// against caller-supplied data and passes. The bytes are already at
    /// `other.txt` — the client's own PUT to the session URL was the commit —
    /// so what this returns is a report about the wrong object rather than a
    /// misdirected write.
    ///
    /// GCS's session URL names the object by itself and cannot be recomputed
    /// from the address, so the derivation the other adopters use is not
    /// available here. This test exists to keep that residual visible: if it
    /// ever starts failing, the plugin gained an anchor and this comment is out
    /// of date.
    #[tokio::test]
    async fn continue_write_cannot_detect_a_fully_rewritten_continuation() {
        let backend = make_backend("asset-bucket");
        // A real session for `other.txt`, with the recorded address rewritten
        // to the address the caller is authorized for.
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=other"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let step = backend
            .continue_write(target, batch, results, None)
            .await
            .expect("no check in this plugin can reach this case");
        match step {
            WriteStep::Done(result) => {
                assert_eq!(result.info.address.as_str(), "gs://asset-bucket/file.txt");
            }
            other => panic!("expected Done, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn continue_write_rejects_session_url_mismatch() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let batch = write_redirect_batch_with(
            &continuation,
            "https://elsewhere.example/v1/upload?upload_id=abc",
        );
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn continue_write_rejects_malformed_continuation() {
        let backend = make_backend("asset-bucket");
        let now = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
        let request_obj = HttpRequest {
            method: "PUT".into(),
            url: "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                .into(),
            headers: Vec::new(),
        };
        let scope = RedirectScope {
            physical_url_prefix:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o".into(),
            operations: AccessOps {
                read: false,
                write: true,
                delete: false,
                update_metadata: false,
            },
            expires_at: now,
            credential: RedirectCredential::None,
        };
        let batch = WriteRedirectBatch {
            continuation: b"not-json".to_vec(),
            redirects: vec![WriteRedirect {
                request: request_obj,
                body_source: RedirectBodySource::UserBytes { offset: 0, len: 0 },
                result_capture: ResultCapture {
                    headers: Vec::new(),
                    body_max_bytes: 1024,
                },
                expires_at: now,
                scope,
                audit_id: "test".into(),
                policy_epoch: 0,
            }],
        };
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn continue_write_rejects_object_name_mismatch() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"different.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn continue_write_rejects_session_url_sibling_prefix_match() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let sibling_url =
            "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/oXXX?upload_id=abc";
        let batch = write_redirect_batch_with(&continuation, sibling_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"name":"file.txt","generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn continue_write_rejects_partial_308_status() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 308,
                captured_headers: Vec::new(),
                captured_body: Vec::new(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    #[tokio::test]
    async fn continue_write_rejects_object_with_no_name_field() {
        let backend = make_backend("asset-bucket");
        let continuation = ResumableContinuation {
            session_url:
                "https://storage.googleapis.com/upload/storage/v1/b/asset-bucket/o?upload_id=abc"
                    .into(),
            target_address: "gs://asset-bucket/file.txt".into(),
        };
        let batch = write_redirect_batch_with(&continuation, &continuation.session_url);
        let results = RedirectResultBatch {
            results: vec![RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: br#"{"generation":"1"}"#.to_vec(),
            }],
        };
        let target = make_target("gs://asset-bucket/file.txt");
        let err = backend
            .continue_write(target, batch, results, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    #[tokio::test]
    async fn write_redirect_unsupported_when_size_hint_is_unknown() {
        let backend = make_backend("asset-bucket");
        let target = make_target("gs://asset-bucket/file.txt");
        let opts = WriteOptions {
            size_hint: None,
            ..WriteOptions::default()
        };
        let err = backend
            .write_redirect(target, opts, None)
            .await
            .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Unsupported);
    }

    #[test]
    fn validate_credentials_rejects_non_json_service_account_bytes() {
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "service_account_key".into(),
            SecretValue::Bytes(SecretBytes(b"definitely-not-json".to_vec())),
        );
        let err = validate_credentials(&bundle).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn validate_credentials_accepts_well_formed_authorized_user_json() {
        let mut bundle = SecretBundle::default();
        let json = serde_json::json!({
            "type": "authorized_user",
            "client_id": "abc",
            "client_secret": "shh",
            "refresh_token": "rt",
        })
        .to_string();
        bundle.fields.insert(
            "service_account_key".into(),
            SecretValue::Bytes(SecretBytes(json.into_bytes())),
        );
        validate_credentials(&bundle).unwrap();
    }

    /// The object name is the decoded path, matching `address::key`.
    ///
    /// A raw slice of the serialized address is the wrong name: the canonical
    /// form still escapes space, controls and `%`, so `gs://b/pub%20x` sliced
    /// raw asks GCS for an object literally named `pub%20x`.
    #[test]
    fn the_object_name_is_the_decoded_path() {
        for (address, expected) in [
            ("gs://example-bucket/pub%20x", "pub x"),
            ("gs://example-bucket/dir/a%25b", "dir/a%b"),
            ("gs://example-bucket/plain/key", "plain/key"),
            ("gs://example-bucket/", ""),
            ("gs://example-bucket/k?generation=7", "k"),
        ] {
            let parsed = parse_gcs_address(&address::parse(address).unwrap()).unwrap();
            assert_eq!(parsed.object, expected, "object of {address}");
        }
    }

    /// A name whose bytes are not valid UTF-8 is refused rather than collapsed.
    ///
    /// The name goes into a JSON API URL path built from a `&str`, so there is
    /// nowhere for those bytes to go. Converting them lossily would make the
    /// backend fetch one object for two distinct addresses.
    #[test]
    fn an_object_name_that_is_not_utf8_is_refused_rather_than_collapsed() {
        let error = parse_gcs_address(&address::parse("gs://example-bucket/x%FF").unwrap())
            .expect_err("a non-UTF-8 object name has no GCS wire spelling");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }
}

#[cfg(test)]
mod user_metadata_declaration_tests {
    use super::*;

    /// This kind's `supports_user_metadata` declaration is what a host reads to
    /// decide whether to compose its attribution layer over this backend's
    /// branch. Asserted here, in the crate that owns the answer, because a host
    /// crate cannot reach it: a plugin crate may not depend on a host-side
    /// crate, and two plugin rlibs in one test binary are a duplicate-symbol
    /// link error under `rust-lld`.
    ///
    /// Flipping it is a behaviour change for every host that loads this plugin —
    /// stores object `metadata` on upload and on resumable-session initiation.
    #[test]
    fn gcs_declares_its_user_metadata_support() {
        let descriptor = kind_descriptor();
        assert_eq!(descriptor.kind, "gcs");
        assert!(
            descriptor.supports_user_metadata,
            "gcs's user-metadata declaration changed; a host composes its \
             attribution layer from it"
        );
    }
}
