// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! AWS SDK client construction for the S3 backend.
//!
//! Builds the per-connection `aws_sdk_s3::Client` on a rustls+ring HTTP
//! transport that combines bundled WebPKI roots and available native roots,
//! including certificates supplied through `SSL_CERT_FILE`. Native root
//! loading is best-effort, so an empty or partially broken platform store does
//! not prevent client construction. The SDK's default `aws-lc` crypto is never
//! pulled.
//!
//! Credentials are **static only**: [`SharedAwsCredentials`] reads the same
//! `Arc<Mutex<Option<AwsCredentials>>>` the backend mutates via
//! `store_credentials`, and the SDK identity cache is disabled
//! (`IdentityCache::no_cache()`) so a host-driven credential refresh after a
//! `401 -> AuthRequired` is picked up on the next request without rebuilding
//! the client — each request reads the current credential from the cell.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::Duration;

use hyper::rt::{Read, ReadBufCursor, Write};
use tokio::net::TcpStream;
use tower_service::Service;

use aws_credential_types::Credentials;
use aws_credential_types::provider::error::CredentialsError;
use aws_credential_types::provider::future::ProvideCredentials as ProvideCredentialsFuture;
use aws_credential_types::provider::{ProvideCredentials, SharedCredentialsProvider};
#[cfg(test)]
use aws_sdk_s3::config::interceptors::InterceptorContext;
use aws_sdk_s3::config::interceptors::{
    BeforeDeserializationInterceptorContextRef, BeforeTransmitInterceptorContextMut,
};
use aws_sdk_s3::config::retry::RetryConfig;
use aws_sdk_s3::config::timeout::TimeoutConfig;
use aws_sdk_s3::config::{
    BehaviorVersion, ConfigBag, IdentityCache, Intercept, Region, RequestChecksumCalculation,
    ResponseChecksumValidation, RuntimeComponents, SharedHttpClient,
};
use aws_sdk_s3::error::BoxError;
use aws_smithy_runtime_api::client::connection::{CaptureSmithyConnection, ConnectionMetadata};
use aws_smithy_runtime_api::client::http::{
    HttpClient, HttpConnector as SmithyHttpConnector, HttpConnectorFuture, HttpConnectorSettings,
    SharedHttpConnector,
};
use aws_smithy_runtime_api::client::orchestrator::{HttpRequest, HttpResponse};
use aws_smithy_runtime_api::client::result::ConnectorError;
use aws_smithy_types::body::SdkBody;
use hyper_rustls::{HttpsConnectorBuilder, MaybeHttpsStream};
use hyper_util::client::legacy::connect::proxy::Tunnel;
use hyper_util::client::legacy::connect::{
    CaptureConnection, Connected, Connection, HttpConnector as TcpConnector, HttpInfo,
    capture_connection,
};
use hyper_util::client::proxy::matcher::Matcher;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};

use aws_smithy_types::config_bag::{Storable, StoreReplace};
use ovstorage_plugin::connection::promotion::{self, EvidenceScope};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;

// Re-exported so the rest of the crate names these through `crate::client`.
pub(crate) use ovstorage_plugin::connection::promotion::{OperationEvidence, RefusalEpoch};
use ovstorage_plugin::content_cache::{CacheStatus, ContentCache, RequestClass, route_label};
use ovstorage_plugin::{Error, ErrorCode, RedactedUrl, Result};

use crate::config::{S3Config, sdk_endpoint_url};
use crate::credentials::AwsCredentials;

/// Direct-origin timeouts. Retries are owned by the host; cache metadata uses
/// the shorter shared proxy-hop bounds in [`cache_routed`].
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

/// A static credential source backed by the backend's live credential cell.
///
/// The SDK consults this on every request (identity caching is disabled), so
/// updates made through `S3Backend::store_credentials` take effect without
/// rebuilding the client.
#[derive(Clone, Debug)]
pub(crate) struct SharedAwsCredentials {
    cell: Arc<Mutex<Option<AwsCredentials>>>,
}

impl SharedAwsCredentials {
    pub(crate) fn new(cell: Arc<Mutex<Option<AwsCredentials>>>) -> Self {
        Self { cell }
    }

    fn load(&self) -> std::result::Result<Credentials, CredentialsError> {
        match self
            .cell
            .lock()
            .expect("credential mutex poisoned")
            .as_ref()
        {
            Some(creds) => Ok(Credentials::new(
                creds.access_key_id.clone(),
                creds.secret_access_key.clone(),
                creds.session_token.clone(),
                // Static keys never expire on their own; a host-driven refresh
                // replaces the cell contents instead.
                None,
                "ovstorage-s3-secretbundle",
            )),
            None => Err(CredentialsError::not_loaded(
                "S3 backend has no credentials configured",
            )),
        }
    }
}

impl ProvideCredentials for SharedAwsCredentials {
    fn provide_credentials<'a>(&'a self) -> ProvideCredentialsFuture<'a>
    where
        Self: 'a,
    {
        ProvideCredentialsFuture::ready(self.load())
    }
}

/// The provider-origin headers an S3 response carries. A response with neither
/// was composed by something that is not an S3 or S3-compatible store: a WAF
/// answering an unrecognized path with a bare 404, or a captive portal or SSO
/// front door answering its own 200.
///
/// The AWS SDK itself treats these two as S3's response metadata
/// (`aws_sdk_s3::operation::RequestIdExt`, which reads `x-amz-id-2`, alongside
/// the `x-amz-request-id` every request id comes from), and MinIO, Ceph RGW,
/// R2 and B2 all stamp `x-amz-request-id`.
///
/// What it does NOT exclude is a CACHE. An HTTP cache replays the upstream
/// response headers verbatim, request id included, so a cache hit is
/// indistinguishable here from a fresh answer. The one cache this plugin knows
/// about is the configured content cache, and the client routed through it
/// reads the cache's own verdict header instead — see [`served_from_cache`]; a
/// cache nobody configured, a CDN in front of an S3-compatible endpoint say,
/// stays invisible here. It also does not exclude adversaries: anything able to answer
/// for the endpoint's hostname is already terminating TLS and can add a header,
/// and from there it could serve the verify probe and produce `Authenticated`
/// directly.
///
/// The residual runs the other way too. A store that stamps neither header —
/// one whose request id rides under a vendor prefix of its own — never has a
/// connection promoted, so a connection of theirs parked by a refused probe
/// stays parked. That is where it is today, so the check regresses nothing, and
/// it is the recoverable direction:
/// a connection parked in error keeps working and clears itself on its next
/// accepted operation, while a connection promoted in error has no path back
/// short of an operator rotating credentials.
const ORIGIN_HEADERS: &[&str] = &["x-amz-request-id", "x-amz-id-2"];

/// Whether a response could only have been produced for a request the store
/// AUTHENTICATED — the evidence `S3Layer::recover` promotes a parked connection
/// on.
///
/// This is not the negation of [`vetoes_promotion`], and collapsing the two
/// would be wrong in a way that matters. They are duals with opposite biases:
/// `S3Driver::verify` asks whether the credential was REFUTED and is
/// deliberately lenient, so an outage or a restricted IAM policy leaves a
/// connection usable. This asks whether the credential was PROVEN, and has to
/// be strict for the mirror-image reason — a 503 from a front door, a throttle,
/// or a request rejected before anything looked at the signature says nothing
/// about the credential.
///
/// `origin_stamped` is whether the response carried one of [`ORIGIN_HEADERS`];
/// it is passed in rather than read here because naming the smithy header type
/// would make this crate depend on the SDK's transport crate directly.
///
/// The origin gate is asked FIRST, so a response from something that is not the
/// store is refused acceptance whatever status it carries. The status half is
/// [`promotion::status_is_routed_verdict`], shared with the azure and gcs
/// plugins, which is also where the deliberate exclusion of `404` is argued.
/// Everything it excludes proves nothing here either — including `403`, which
/// is a refusal of some kind either way.
fn proves_credentials(status: u16, origin_stamped: bool) -> bool {
    if !origin_stamped {
        tracing::debug!(
            plugin = "s3",
            status,
            "s3: response carries no x-amz-request-id or x-amz-id-2; not \
             counting it as acceptance"
        );
        return false;
    }
    promotion::status_is_routed_verdict(status)
}

/// Whether a response should VETO a promotion, judged from the status line
/// alone: any `400`, `401` or `403`.
///
/// `400` is there because S3 puts three of its definitive credential rejections
/// behind it. `S3Driver::verify` parks on `ExpiredToken`, `InvalidToken` and
/// `TokenRefreshRequired`, and the service answers all three with `400` — so
/// without this arm a session-token expiry mid-operation would leave an earlier
/// request's acceptance free to promote a credential that had just died.
///
/// The cost is not exotic and is worth naming: `copy` and `rename` issue a
/// single `CopyObject`, which AWS refuses with `400 InvalidRequest` for a source
/// over 5 GiB — routine in an asset store — and an S3-compatible store answers
/// `400` for parameters it does not implement. Each withholds promotion for
/// operations overlapping it, until one runs clear of one. That is the
/// recoverable direction; a session token that expires mid-operation and
/// promotes on an earlier request's acceptance is not.
///
/// Deliberately BROADER than the rule `S3Driver::verify` parks on — the two are
/// not interchangeable, and a new call site has to pick between them on the
/// question being asked. They lean opposite ways on purpose. `verify` asks "was
/// this credential definitively REFUTED?" and is lenient, so an ambiguous
/// refusal does not park a connection that works. This asks "might this
/// credential have been refused?" and is conservative, because its only power is
/// to WITHHOLD a promotion.
///
/// The azure and gcs siblings do not veto on an authorization-SCOPE 403 — azure
/// reads the verdict from `x-ms-error-code`, and gcs's mapping makes 403 mean
/// "identified, then scoped" outright. This deliberately does veto, because on
/// S3 that discrimination is not available where it would have to be made. S3 carries its error code in the
/// response BODY, so reading it means waiting for deserialization — and the
/// smithy orchestrator runs its attempt finalizer INSIDE the attempt-timeout
/// future, so a `403` whose body stalls past the timeout would never be judged
/// at all. A refusal lost that way lets an earlier request of the same operation
/// promote a credential that has just died. Judging on the status line cannot
/// lose one.
///
/// Two further things a carve-out would have got wrong even when it did run:
/// `S3Driver::verify`'s own doc records that some stores report a DISABLED key
/// as plain `AccessDenied`, and an S3-compatible store may spell its codes its
/// own way or sit behind a proxy that strips them.
///
/// **The cost is real and it is not bounded, and that is the deliberate trade.**
/// A host rendering permission badges provokes `403 AccessDenied` continuously
/// — `check_access`'s object arm is a `HeadObject` the principal may not read —
/// and those DO count: [`EVIDENCE_SUPPRESSED`] suppresses only the probe's
/// successes. On such a host the connection-wide epoch may never hold still
/// long enough for a concurrent operation to find it unchanged, so promotion can
/// be unreachable for as long as that workload runs, and `refresh` being
/// `Unsupported` means nothing retries it.
///
/// It is still the right way round. That connection stays exactly where it was
/// before this mechanism existed — parked, and fully working — whereas dropping
/// those refusals lets a concurrent operation's earlier acceptance promote a
/// credential the store has since refused, which nothing can undo. Withholding
/// is the recoverable direction even when the withholding does not end.
fn vetoes_promotion(status: u16) -> bool {
    matches!(status, 400 | 401 | 403)
}

tokio::task_local! {
    /// Set while a request's SUCCESSES must not be counted as evidence.
    ///
    /// `check_access` is the only user. It exists to ASK the store what the
    /// caller may do, and it asks by provoking the answer — its bucket arm calls
    /// `GetBucketPolicyStatus`, its object arm a `HeadObject` the principal may
    /// not read — so a `200` it receives is the answer to its own question
    /// rather than evidence the connection earned. It must not promote on that.
    ///
    /// **Only acceptance is suppressed. Every refusal still counts.** Dropping
    /// them was tried and is wrong: a refusal this probe hears is one the
    /// CONNECTION heard, and dropping it lets a concurrent operation's earlier
    /// acceptance promote a credential that has since died — a key disabled
    /// mid-sweep is answered `403` to the probe, dropped, and the ordinary
    /// operation still in flight finds the epoch unchanged and promotes. Nothing
    /// demotes it afterwards: `refresh` is `Unsupported` and no data-path
    /// operation parks a connection.
    ///
    /// The price is stated at [`vetoes_promotion`] and it is not small: a
    /// permission-rendering host provokes a `403` per visible row, which can
    /// keep the epoch moving continuously, so promotion may never happen while
    /// that workload runs.
    ///
    /// The azure sibling's `send_advisory` makes the OPPOSITE trade on what
    /// looks like the same question — it drops ambiguous refusals and keeps
    /// acceptance — and the difference is what the two are for. That path is a
    /// best-effort request whose failure the caller ignores, so its answer is
    /// incidental to an operation that is doing something else; this one IS the
    /// operation, and its whole output is a verdict about permissions.
    static EVIDENCE_SUPPRESSED: ();

    /// The evidence sink belonging to the operation running on this task.
    ///
    /// Installed by `S3Layer`'s witness around the operation future and read by
    /// the `PromotionEvidence` interceptor's `read_after_transmit`. Absent for
    /// work that belongs to no operation — the SQS watch poller, which runs on a
    /// task of its own — and a verdict recorded nowhere can vindicate nothing,
    /// which is the safe way round.
    static OPERATION_EVIDENCE: Arc<OperationEvidence>;
}

/// This plugin's acceptance sink, naming [`OPERATION_EVIDENCE`] for the shared
/// [`promotion`] machinery.
///
/// The sink is scoped this tightly because a connection is one set of SDK
/// clients shared by every operation running against it, and under the broker
/// those are unrelated remote callers. A connection-wide tally would let a
/// caller whose own operation never reached the service — a `read`, which only
/// presigns a URL — be vindicated by a neighbour's request. A wrong promotion
/// is unrecoverable: `S3Driver::refresh` is `Unsupported`, and no data-path
/// operation parks a connection.
///
/// Refusal is not recorded in the sink at all. It belongs to the connection —
/// see [`RefusalEpoch`] — because the credential is one object and a refusal
/// answered to anyone condemns it for everyone.
pub(crate) struct S3Evidence;

impl EvidenceScope for S3Evidence {
    fn sink() -> &'static tokio::task::LocalKey<Arc<OperationEvidence>> {
        &OPERATION_EVIDENCE
    }
}

/// Run `future` with the ACCEPTANCES its requests earn discarded. Its refusals
/// still count — see [`EVIDENCE_SUPPRESSED`] for why they are not the
/// operation's to drop.
pub(crate) async fn without_promotion_evidence<T>(
    future: impl std::future::Future<Output = T>,
) -> T {
    EVIDENCE_SUPPRESSED.scope((), future).await
}

/// Run `future` with `evidence` installed as the operation's acceptance sink.
pub(crate) async fn with_operation_evidence<T>(
    evidence: Arc<OperationEvidence>,
    future: impl std::future::Future<Output = T>,
) -> T {
    promotion::with_operation_evidence::<S3Evidence, _>(evidence, future).await
}

/// Records each response's verdict for the connection promotion rule: an
/// acceptance to the operation that earned it, a refusal to the whole
/// connection.
///
/// An SDK interceptor rather than a wrapper around a send function — the shape
/// the gcs sibling uses — because the AWS SDK owns the transport here and this
/// is the seam it offers. It also reaches every operation the plugin calls
/// without a call site having to remember.
///
/// This plugin needs no redirect guard, unlike its azure and gcs siblings,
/// which both withhold evidence for a response fetched after one. The reason is
/// the transport: `aws-smithy-http-client` has no follow-redirect layer, so a
/// `3xx` is returned to the caller rather than chased, and every response judged
/// here is the answer to the request this process signed.
///
/// `read_after_transmit` is the hook, and the choice is load-bearing: smithy
/// invokes it the moment the response arrives, with the status and headers
/// available and the body still unread. Everything here is judged from those,
/// so no verdict can be lost to a body that stalls or a stream that fails
/// mid-flight — which the later `read_after_attempt` could not promise, because
/// smithy runs its attempt finalizer inside the attempt-timeout future.
///
/// Reading the failure arm is deliberate: a 412 for a lost precondition is a
/// request the store authenticated, and a workload made of them would otherwise
/// leave a working connection parked for ever.
///
/// The content cache adds one case the cache-routed client has to handle and
/// the direct client never meets. A `HIT` is the origin's answer to an EARLIER
/// request — possibly signed by another process with another credential —
/// replayed with its `x-amz-request-id` intact, so it passes the origin gate
/// while proving nothing about this connection's key; and one acceptance
/// promotes for good. Such a response is therefore judged as no evidence at all
/// on the acceptance side, while a replayed refusal still counts, because
/// withholding is the recoverable direction. [`served_from_cache`] draws the
/// line, and only the client built with [`Self::via_content_cache`] asks it.
///
/// Anonymous connections never reach here: their client is built by
/// [`build_anonymous_s3_client`], which attaches no interceptor, so an unsigned
/// request records no evidence for a connection that has no credential to
/// prove.
#[derive(Debug)]
struct PromotionEvidence {
    /// The connection's refusal epoch.
    ///
    /// What "refuses the credential" means here is narrower than "answers an
    /// error" and broader than certainty. A `403` DOES advance it, because at
    /// the status line a policy denial and a refused signature are the same
    /// response — see [`vetoes_promotion`] for why that ambiguity is resolved
    /// conservatively — and it advances even for an evidence-suppressed
    /// operation, because a refusal that probe hears is one the connection
    /// heard. It is not evidence FOR the credential either:
    /// [`proves_credentials`] excludes every `403`.
    ///
    /// The SQS client carries no interceptor, so a watch poller's refusals do
    /// not reach it. See [`build_sqs_client`] for why. A watch-only connection
    /// therefore contributes evidence in neither direction and simply stays as
    /// it is.
    refusals: RefusalEpoch,
    /// Whether this client's responses arrive through the configured content
    /// cache, where a replayed entry carries an origin stamp the origin never
    /// issued for this request — see [`served_from_cache`].
    via_content_cache: bool,
}

impl PromotionEvidence {
    /// Evidence for a client that talks to the origin itself.
    fn direct(refusals: RefusalEpoch) -> Self {
        Self {
            refusals,
            via_content_cache: false,
        }
    }

    /// Evidence for a client routed through the content cache.
    fn via_content_cache(refusals: RefusalEpoch) -> Self {
        Self {
            refusals,
            via_content_cache: true,
        }
    }
}

impl Intercept for PromotionEvidence {
    fn name(&self) -> &'static str {
        "ovstorage-s3-promotion-evidence"
    }

    fn read_after_transmit(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _components: &RuntimeComponents,
        _cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let response = context.response();
        let status = response.status().as_u16();
        // One judgment, two scopes: a refusal condemns the credential for the
        // whole connection, while an acceptance vindicates only the operation
        // that earned it. The refusal arm comes first and is unconditional:
        // neither suppression nor a cache replay narrows it.
        if vetoes_promotion(status) {
            self.refusals.bump();
            return Ok(());
        }
        if EVIDENCE_SUPPRESSED.try_with(|()| ()).is_ok() {
            return Ok(());
        }
        if self.via_content_cache {
            let cache_status = CacheStatus::from_headers(response.headers().iter());
            if served_from_cache(&cache_status) {
                tracing::debug!(
                    plugin = "s3",
                    status,
                    content_cache.status = %cache_status.status.as_deref().unwrap_or("none"),
                    content_cache.age = %cache_status.age.as_deref().unwrap_or("none"),
                    "s3: response was served by the content cache; not counting it as \
                     acceptance"
                );
                return Ok(());
            }
        }
        let origin_stamped = ORIGIN_HEADERS
            .iter()
            .any(|name| response.headers().get(*name).is_some());
        if proves_credentials(status, origin_stamped) {
            // Credit the operation running on this task, if any. Work that
            // belongs to no operation — the SQS watch poller — credits nothing,
            // and an acceptance recorded nowhere vindicates nobody. Refusals
            // are not routed through here at all: they go to the
            // connection-wide epoch, so the ones this task-local would have
            // dropped still veto.
            promotion::credit_operation_acceptance::<S3Evidence>();
        }
        Ok(())
    }
}

/// Whether a response was served by the content cache itself rather than by the
/// origin answering this request.
///
/// The verdicts are nginx's `$upstream_cache_status` values as
/// [`CacheStatus::label`] reads them, and the rule is an allow-list: only
/// `MISS`, `BYPASS`, `EXPIRED` and `REVALIDATED` mean the origin answered this
/// request (a revalidation is the origin's `304` to the conditional request
/// the cache made on this request's behalf), and only they, or no cache header
/// at all, let a response go on to prove the credential. `HIT`, `STALE` and
/// `UPDATING` are replays of a stored entry, and a value this code cannot read
/// is treated the same way, because a cache that is speaking but not
/// understood is not the origin. An `Age` header is a cache's own statement
/// that the entry sat in it for that long, so it counts whatever the status
/// header says or omits, `0` included — a cache that emits `Age` without a
/// status header is otherwise unreadable, and withholding an acceptance is the
/// recoverable direction. No cache header at all is an origin verdict, which
/// keeps a cache-routed client whose hop is transparent promoting exactly as
/// the direct one does.
fn served_from_cache(status: &CacheStatus) -> bool {
    !status.is_origin_verdict()
}

/// Construct the S3 TLS trust store from bundled WebPKI roots and whatever
/// native certificates are available. Native loading is best-effort: an empty
/// or partially broken platform store must not prevent client construction.
pub(crate) fn s3_root_store_with_native(
    certs: impl IntoIterator<Item = CertificateDer<'static>>,
    errors: &[impl std::fmt::Debug],
) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .roots
        .extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if !errors.is_empty() {
        tracing::warn!("native root CA certificate loading errors: {errors:?}");
    }
    let (valid, invalid) = roots.add_parsable_certificates(certs);
    if valid == 0 {
        tracing::warn!("no native root CA certificates were added to the S3 trust store");
    }
    if invalid > 0 {
        tracing::warn!(invalid, "invalid native root CA certificates were skipped");
    }
    roots
}

pub(crate) fn s3_root_store() -> RootCertStore {
    let loaded = rustls_native_certs::load_native_certs();
    s3_root_store_with_native(loaded.certs, &loaded.errors)
}

pub(crate) fn s3_tls_config() -> rustls::ClientConfig {
    rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
        .with_safe_default_protocol_versions()
        .expect("ring supports rustls default protocol versions")
        .with_root_certificates(s3_root_store())
        .with_no_client_auth()
}

/// Extract a Smithy `ConnectionMetadata` from a hyper-util `CaptureConnection`.
///
/// The poison closure delegates to `Connected::poison()` on the captured
/// hyper connection, so the SDK's `ConnectionPoisoningInterceptor` can mark
/// the pooled connection for closure after a transient error.
pub(crate) fn extract_smithy_connection(
    capture_conn: &CaptureConnection,
) -> Option<ConnectionMetadata> {
    let capture_conn = capture_conn.clone();
    if let Some(conn) = capture_conn.clone().connection_metadata().as_ref() {
        let mut extensions = hyper::http::Extensions::new();
        conn.get_extras(&mut extensions);
        let http_info = extensions.get::<HttpInfo>();
        let mut builder = ConnectionMetadata::builder()
            .proxied(conn.is_proxied())
            .poison_fn(move || match capture_conn.connection_metadata().as_ref() {
                Some(conn) => conn.poison(),
                None => tracing::trace!("no connection existed to poison"),
            });

        builder
            .set_local_addr(http_info.map(|info| info.local_addr()))
            .set_remote_addr(http_info.map(|info| info.remote_addr()));

        Some(builder.build())
    } else {
        None
    }
}

type ConnectorCacheKey = (Option<Duration>, Option<Duration>);

/// Smithy HTTP client using the S3 combined-root rustls policy.
struct VerifiedS3HttpClient {
    matcher: Arc<Matcher>,
    tls: rustls::ClientConfig,
    connectors: Mutex<HashMap<ConnectorCacheKey, SharedHttpConnector>>,
}

impl std::fmt::Debug for VerifiedS3HttpClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedS3HttpClient")
            .finish_non_exhaustive()
    }
}

impl HttpClient for VerifiedS3HttpClient {
    fn http_connector(
        &self,
        settings: &HttpConnectorSettings,
        _components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        let key = (settings.connect_timeout(), settings.read_timeout());
        let mut connectors = self
            .connectors
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        connectors
            .entry(key)
            .or_insert_with(|| {
                SharedHttpConnector::new(VerifiedS3Connector::new(
                    self.matcher.clone(),
                    self.tls.clone(),
                    key.0,
                    key.1,
                ))
            })
            .clone()
    }
}

struct VerifiedS3Connector {
    client: hyper_util::client::legacy::Client<VerifiedProxyConnector, SdkBody>,
    matcher: Arc<Matcher>,
    read_timeout: Option<Duration>,
}

impl std::fmt::Debug for VerifiedS3Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedS3Connector")
            .field("read_timeout", &self.read_timeout)
            .finish_non_exhaustive()
    }
}

impl VerifiedS3Connector {
    fn new(
        matcher: Arc<Matcher>,
        tls: rustls::ClientConfig,
        connect_timeout: Option<Duration>,
        read_timeout: Option<Duration>,
    ) -> Self {
        let mut tcp = TcpConnector::new();
        tcp.enforce_http(false);
        tcp.set_nodelay(true);
        let https = HttpsConnectorBuilder::new()
            .with_tls_config(tls.clone())
            .https_or_http()
            .enable_http1()
            .enable_http2()
            .wrap_connector(tcp.clone());
        // hyper-util's tunnel writes HTTP/1.1 CONNECT, even to a TLS proxy.
        let tunnel_https = HttpsConnectorBuilder::new()
            .with_tls_config(tls.clone())
            .https_or_http()
            .enable_http1()
            .wrap_connector(tcp);
        let connector = VerifiedProxyConnector {
            matcher: matcher.clone(),
            https,
            tunnel_https,
            tls,
            connect_timeout,
        };
        let mut builder = hyper_util::client::legacy::Client::builder(TokioExecutor::new());
        builder.pool_timer(TokioTimer::new());
        Self {
            client: builder.build(connector),
            matcher,
            read_timeout,
        }
    }
}

impl SmithyHttpConnector for VerifiedS3Connector {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let mut request = match request.try_into_http1x() {
            Ok(request) => request,
            Err(err) => return HttpConnectorFuture::ready(Err(ConnectorError::user(err.into()))),
        };
        if request.uri().scheme() == Some(&hyper::http::uri::Scheme::HTTP)
            && !request
                .headers()
                .contains_key(hyper::header::PROXY_AUTHORIZATION)
            && let Some(intercept) = self.matcher.intercept(request.uri())
            && let Some(auth) = intercept.basic_auth()
        {
            request
                .headers_mut()
                .insert(hyper::header::PROXY_AUTHORIZATION, auth.clone());
        }
        // Register a connection retriever so the SDK's
        // `ConnectionPoisoningInterceptor` can poison the pooled hyper
        // connection after a transient error instead of reusing it.
        let captured = capture_connection(&mut request);
        if let Some(capture_smithy_connection) =
            request.extensions().get::<CaptureSmithyConnection>()
        {
            capture_smithy_connection
                .set_connection_retriever(move || extract_smithy_connection(&captured));
        }
        let response = self.client.request(request);
        let read_timeout = self.read_timeout;
        HttpConnectorFuture::new(async move {
            let response = match read_timeout {
                Some(limit) => match tokio::time::timeout(limit, response).await {
                    Ok(response) => response,
                    Err(_) => {
                        return Err(ConnectorError::timeout(Box::new(
                            crate::cache_http::HttpTimedOut {
                                phase: "response headers",
                                limit,
                            },
                        )));
                    }
                },
                None => response.await,
            };
            let response = response
                .map_err(crate::cache_http::classify_client_error)?
                .map(SdkBody::from_body_1_x);
            HttpResponse::try_from(response).map_err(|err| ConnectorError::other(err.into(), None))
        })
    }
}

#[derive(Clone)]
struct VerifiedProxyConnector {
    matcher: Arc<Matcher>,
    https: hyper_rustls::HttpsConnector<TcpConnector>,
    tunnel_https: hyper_rustls::HttpsConnector<TcpConnector>,
    tls: rustls::ClientConfig,
    connect_timeout: Option<Duration>,
}

impl Service<hyper::Uri> for VerifiedProxyConnector {
    type Response = VerifiedS3Connection;
    type Error = BoxError;
    type Future = Pin<
        Box<
            dyn std::future::Future<Output = std::result::Result<Self::Response, Self::Error>>
                + Send,
        >,
    >;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<std::result::Result<(), Self::Error>> {
        self.https.poll_ready(cx)
    }

    fn call(&mut self, destination: hyper::Uri) -> Self::Future {
        let intercept = self.matcher.intercept(&destination);
        let connect_timeout = self.connect_timeout;
        if let Some(intercept) = intercept {
            if destination.scheme() == Some(&hyper::http::uri::Scheme::HTTPS) {
                let tunnel = Tunnel::new(intercept.uri().clone(), self.tunnel_https.clone());
                let tunnel = match intercept.basic_auth() {
                    Some(auth) => tunnel.with_auth(auth.clone()),
                    None => tunnel,
                };
                let mut tunneled_https = HttpsConnectorBuilder::new()
                    .with_tls_config(self.tls.clone())
                    .https_only()
                    .enable_http1()
                    .enable_http2()
                    .wrap_connector(tunnel);
                let connect = tunneled_https.call(destination);
                Box::pin(async move {
                    let stream = await_connect(connect, connect_timeout).await?;
                    Ok(VerifiedS3Connection::Tunneled(Box::new(stream)))
                })
            } else {
                let connect = self.https.call(intercept.uri().clone());
                Box::pin(async move {
                    let stream = await_connect(connect, connect_timeout).await?;
                    Ok(VerifiedS3Connection::Direct {
                        stream: Box::new(stream),
                        proxied: true,
                    })
                })
            }
        } else {
            let connect = self.https.call(destination);
            Box::pin(async move {
                let stream = await_connect(connect, connect_timeout).await?;
                Ok(VerifiedS3Connection::Direct {
                    stream: Box::new(stream),
                    proxied: false,
                })
            })
        }
    }
}

async fn await_connect<F, T>(
    connect: F,
    connect_timeout: Option<Duration>,
) -> std::result::Result<T, BoxError>
where
    F: std::future::Future<Output = std::result::Result<T, BoxError>>,
{
    match connect_timeout {
        Some(limit) => match tokio::time::timeout(limit, connect).await {
            Ok(connected) => connected,
            Err(_) => Err(Box::new(crate::cache_http::HttpTimedOut {
                phase: "connect",
                limit,
            }) as BoxError),
        },
        None => connect.await,
    }
}

enum VerifiedS3Connection {
    Direct {
        stream: Box<MaybeHttpsStream<TokioIo<TcpStream>>>,
        proxied: bool,
    },
    Tunneled(Box<MaybeHttpsStream<MaybeHttpsStream<TokioIo<TcpStream>>>>),
}

impl Connection for VerifiedS3Connection {
    fn connected(&self) -> Connected {
        match self {
            Self::Direct { stream, proxied } => stream.connected().proxy(*proxied),
            Self::Tunneled(stream) => stream.connected(),
        }
    }
}

impl Read for VerifiedS3Connection {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(&mut **stream).poll_read(cx, buf),
            Self::Tunneled(stream) => Pin::new(&mut **stream).poll_read(cx, buf),
        }
    }
}

impl Write for VerifiedS3Connection {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(&mut **stream).poll_write(cx, buf),
            Self::Tunneled(stream) => Pin::new(&mut **stream).poll_write(cx, buf),
        }
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(&mut **stream).poll_write_vectored(cx, bufs),
            Self::Tunneled(stream) => Pin::new(&mut **stream).poll_write_vectored(cx, bufs),
        }
    }

    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Direct { stream, .. } => stream.is_write_vectored(),
            Self::Tunneled(stream) => stream.is_write_vectored(),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(&mut **stream).poll_flush(cx),
            Self::Tunneled(stream) => Pin::new(&mut **stream).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct { stream, .. } => Pin::new(&mut **stream).poll_shutdown(cx),
            Self::Tunneled(stream) => Pin::new(&mut **stream).poll_shutdown(cx),
        }
    }
}

/// Build a direct rustls+ring HTTP client combining bundled WebPKI roots with
/// available native roots.
///
/// Snapshots the standard `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` /
/// `NO_PROXY` environment. Cache-routed clients are constructed separately by
/// [`build_cache_http_client`].
pub(crate) fn build_http_client() -> SharedHttpClient {
    SharedHttpClient::new(VerifiedS3HttpClient {
        matcher: Arc::new(Matcher::from_env()),
        tls: s3_tls_config(),
        connectors: Mutex::new(HashMap::new()),
    })
}

/// Add the host token after the SDK has composed its own identification.
#[derive(Debug)]
struct ProductUserAgent(Option<String>);

impl Intercept for ProductUserAgent {
    fn name(&self) -> &'static str {
        "ProductUserAgent"
    }

    fn modify_before_transmit(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _runtime_components: &RuntimeComponents,
        _cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        if let Some(token) = &self.0 {
            let headers = context.request_mut().headers_mut();
            let agent = match headers.get("user-agent") {
                Some(sdk) => format!("{token} {sdk}"),
                None => token.clone(),
            };
            headers.try_insert("user-agent", agent)?;
        }
        Ok(())
    }
}

/// Build the HTTP client for cache-routed requests.
///
/// An HTTPS cache endpoint with `content_cache_tls_verify = false` gets the
/// relaxed-verifier client in [`crate::cache_http::build_unverified_proxy_client`],
/// whose only TLS peer is the proxy. Every other configuration (a plaintext
/// cache URL, or an HTTPS one whose certificate verifies) uses
/// [`crate::cache_http::build_verified_proxy_client`], which verifies TLS peers
/// against the combined WebPKI + native root store.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] when the dedicated client cannot be
/// built from the validated cache URL.
pub(crate) fn build_cache_http_client(cache: &ContentCache) -> Result<SharedHttpClient> {
    if cache.proxy.scheme() == "https" && !cache.tls_verify {
        return crate::cache_http::build_unverified_proxy_client(cache);
    }
    crate::cache_http::build_verified_proxy_client(cache)
}

/// The `Cache-Control` the cache-routed client stamps on every request it
/// sends: [`RequestClass::Metadata`]'s policy, read from the shared table so
/// the two cannot drift. Metadata is the only class that client carries —
/// `crate::backend` can ask its clients for metadata and write requests only,
/// so a data body, which has to stay cacheable, cannot reach this interceptor.
const METADATA_CACHE_CONTROL: Option<&str> = RequestClass::Metadata.cache_control();

/// One cache-routed request as its response event names it, carried in the
/// operation's config bag from the transmit hook to the response hook.
///
/// Both values are taken before the transmit hook rewrites the request: the
/// response hook sees only the request as sent, whose scheme is by then
/// `http` whether the origin was `https` or not, and Smithy's response-phase
/// context exposes no request at all. The entry is replaced on every attempt,
/// since the orchestrator re-runs the transmit hook before each retry.
#[derive(Clone, Debug)]
struct ContentCacheHop {
    /// The request method.
    method: String,
    /// The origin URL, already redacted for the log.
    origin: String,
}

impl Storable for ContentCacheHop {
    type Storer = StoreReplace<Self>;
}

/// Applies content-cache mutations at the last mutable hook before transport.
///
/// Signing precedes this hook, so changing `https` to `http` cannot alter the
/// SigV4 canonical request. Presigning is refused before either mutation. The
/// metadata builders are intentionally separate from the general S3 builders,
/// which keeps every client used by `.presigned(...)` free of this interceptor.
///
/// Runs once per attempt: the orchestrator rewinds to the unsigned request
/// before a retry, re-signs it, and comes through here again, so a retried
/// request is flipped and marked exactly like the first one.
#[derive(Debug)]
struct ContentCacheTransmit;

impl ContentCacheTransmit {
    fn modify_request(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        // The generated SDK's PresigningMarker is crate-private, and
        // PresigningConfig is not Storable in its ConfigBag. At this
        // post-signing hook every SDK presign instead carries the public,
        // unambiguous X-Amz-Signature query field. Check it before borrowing
        // the request mutably so refusal is mutation-free.
        if has_sigv4_presign_query(context.request().uri()) {
            return Err("s3 content-cache transmit interceptor refuses presigning".into());
        }

        let request = context.request_mut();
        // A URI the SDK built always parses; the fallback exists so a signed
        // query never reaches the log if that ever stops being true.
        cfg.interceptor_state().store_put(ContentCacheHop {
            method: request.method().to_string(),
            origin: url::Url::parse(request.uri())
                .map(|url| RedactedUrl(&url).to_string())
                .unwrap_or_default(),
        });
        let logical_url = url::Url::parse(request.uri())?;
        let transmit_url = ovstorage_plugin::content_cache::transmit_url(&logical_url)?;
        request.set_uri(transmit_url.as_str())?;
        if let Some(cache_control) = METADATA_CACHE_CONTROL {
            request.headers_mut().insert("cache-control", cache_control);
        }
        Ok(())
    }
}

impl Intercept for ContentCacheTransmit {
    fn name(&self) -> &'static str {
        "ovstorage-s3-content-cache-transmit"
    }

    fn modify_before_transmit(
        &self,
        context: &mut BeforeTransmitInterceptorContextMut<'_>,
        _components: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        self.modify_request(context, cfg)
    }

    fn read_after_transmit(
        &self,
        context: &BeforeDeserializationInterceptorContextRef<'_>,
        _components: &RuntimeComponents,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let cache_status = CacheStatus::from_headers(context.response().headers().iter());
        let hop = cfg.load::<ContentCacheHop>();
        // Smithy's response type carries no negotiated HTTP version, so this
        // event alone has no `http.version`.
        tracing::debug!(
            plugin = "s3",
            content_cache.status = %cache_status.status_or_none(),
            content_cache.via = %cache_status.via_or_none(),
            content_cache.age = %cache_status.age_or_none(),
            http.method = %hop.map_or("", |hop| hop.method.as_str()),
            url = %hop.map_or("", |hop| hop.origin.as_str()),
            "s3: content-cache response"
        );
        cache_status.record_metric_for(route_label::S3);
        Ok(())
    }
}

fn has_sigv4_presign_query(uri: &str) -> bool {
    uri.split_once('?').is_some_and(|(_, query)| {
        query.split('&').any(|part| {
            part.split_once('=')
                .map(|(key, _)| key)
                .unwrap_or(part)
                .eq_ignore_ascii_case("x-amz-signature")
        })
    })
}

/// Cache metadata makes one attempt; the host RetryWrapper owns retries.
/// Metadata retains the direct origin's operation budget, including slow list
/// bodies; proxy connection establishment has the shorter shared bound.
fn cache_routed(builder: aws_sdk_s3::config::Builder) -> aws_sdk_s3::config::Builder {
    builder
        .timeout_config(
            TimeoutConfig::builder()
                .operation_timeout(REQUEST_TIMEOUT)
                .operation_attempt_timeout(REQUEST_TIMEOUT)
                .connect_timeout(ovstorage_plugin::content_cache::CONNECT_TIMEOUT)
                .build(),
        )
        .interceptor(ContentCacheTransmit)
}

/// The transport and endpoint settings both client shapes share.
///
/// - region carries the SigV4 credential-scope region (`signing_region()`,
///   which is the literal `auto` for R2/B2);
/// - `force_path_style` and `endpoint_url` come straight from the config's
///   compatibility profile;
/// - retries are disabled (the host owns retry, via `ConnectionSet::with_recovery`
///   and the route-level retry Layer);
/// - request/response checksum calculation is `WhenRequired` so no default
///   `x-amz-checksum-*` headers are emitted (S3-compatible stores such as
///   MinIO/R2/B2 can reject unexpected checksum headers).
///
/// The region is set on the anonymous client too. It reaches the wire only
/// through the SigV4 credential scope, which an unsigned request has none of,
/// but the SDK's endpoint rules read it to build the virtual-hosted host name
/// for AWS-shaped buckets — so omitting it would break address construction
/// rather than remove a signature.
fn s3_config_builder(config: &S3Config, http: SharedHttpClient) -> aws_sdk_s3::config::Builder {
    aws_sdk_s3::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .interceptor(ProductUserAgent(config.product_token.clone()))
        .http_client(http)
        .region(Region::new(config.signing_region().to_string()))
        .force_path_style(config.use_path_style())
        .retry_config(RetryConfig::disabled())
        .timeout_config(
            TimeoutConfig::builder()
                .operation_timeout(REQUEST_TIMEOUT)
                .operation_attempt_timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .build(),
        )
        .request_checksum_calculation(RequestChecksumCalculation::WhenRequired)
        .response_checksum_validation(ResponseChecksumValidation::WhenRequired)
}

fn signing_s3_config_builder(
    config: &S3Config,
    credentials: SharedAwsCredentials,
    http: SharedHttpClient,
    evidence: PromotionEvidence,
) -> aws_sdk_s3::config::Builder {
    s3_config_builder(config, http)
        .interceptor(evidence)
        .credentials_provider(SharedCredentialsProvider::new(credentials))
        .identity_cache(IdentityCache::no_cache())
}

/// Build the per-connection signing `aws_sdk_s3::Client`.
pub(crate) fn build_s3_client(
    config: &S3Config,
    credentials: SharedAwsCredentials,
    http: SharedHttpClient,
    refusals: RefusalEpoch,
) -> Result<aws_sdk_s3::Client> {
    let mut builder = signing_s3_config_builder(
        config,
        credentials,
        http,
        PromotionEvidence::direct(refusals),
    );

    if let Some(endpoint) = sdk_endpoint_url(config)? {
        builder = builder.endpoint_url(endpoint);
    }

    Ok(aws_sdk_s3::Client::from_conf(builder.build()))
}

/// Build the signing client used for cache-routed S3 metadata operations.
///
/// The caller supplies a connector created with
/// [`build_cache_http_client`]. This client is not used for presigning or
/// write operations. It differs from the direct client in the two ways
/// [`cache_routed`] applies, and in judging promotion evidence with the cache
/// in mind ([`PromotionEvidence::via_content_cache`]).
pub(crate) fn build_metadata_s3_client(
    config: &S3Config,
    credentials: SharedAwsCredentials,
    cache_http: SharedHttpClient,
    refusals: RefusalEpoch,
) -> Result<aws_sdk_s3::Client> {
    let mut builder = cache_routed(signing_s3_config_builder(
        config,
        credentials,
        cache_http,
        PromotionEvidence::via_content_cache(refusals),
    ));

    if let Some(endpoint) = sdk_endpoint_url(config)? {
        builder = builder.endpoint_url(endpoint);
    }

    Ok(aws_sdk_s3::Client::from_conf(builder.build()))
}

/// Build the per-connection UNSIGNED `aws_sdk_s3::Client` for an anonymous
/// connection.
///
/// The whole of the difference is that no credentials provider is registered.
/// The SigV4 auth scheme then has no identity resolver, so the orchestrator
/// skips it and takes the next option the resolver offers, which for S3 is
/// `smithy.api#noAuth`: the service's own model lists it, so
/// `aws_sdk_s3::config::auth::DefaultAuthSchemeResolver` returns it among the
/// defaults. The request leaves carrying no `Authorization` header and no
/// `X-Amz-*` signature, and S3 evaluates it as the anonymous principal, which
/// is who a public bucket's policy grants to. This is what `aws_config`'s
/// `no_credentials()` amounts to, expressed on the service config because this
/// plugin never loads an `SdkConfig`.
///
/// `Config::allow_no_auth()` is deliberately NOT set. It exists to add that
/// option for a service whose model does **not** offer it, and S3's does — it
/// was measured here to change nothing, the wire form being identical with and
/// without it, so it would be one more line to keep in step for no effect.
///
/// The dependency this rests on is therefore the resolver's default list, plus
/// nobody calling `set_auth_scheme_resolver` on the anonymous builder. Neither
/// is a compile error to break, so what holds the property is
/// `tests/anonymous_public_bucket.rs`, which asserts the absence of
/// `Authorization` on the wire against a control that asserts its presence for
/// a credentialed connection.
///
/// Deliberately carries NO [`PromotionEvidence`] interceptor. That mechanism
/// exists to decide whether a CREDENTIAL was proven or refused, and an
/// anonymous connection has none: it is `ConnectionAuthState::Anonymous`
/// permanently, never parked and so never awaiting promotion. Attaching the
/// interceptor would record verdicts about a credential that does not exist.
/// This matches [`build_sqs_client`], which omits it for its own reason.
pub(crate) fn build_anonymous_s3_client(
    config: &S3Config,
    http: SharedHttpClient,
) -> Result<aws_sdk_s3::Client> {
    let mut builder = s3_config_builder(config, http);

    if let Some(endpoint) = sdk_endpoint_url(config)? {
        builder = builder.endpoint_url(endpoint);
    }

    Ok(aws_sdk_s3::Client::from_conf(builder.build()))
}

/// Build the unsigned client used for cache-routed S3 metadata operations.
pub(crate) fn build_anonymous_metadata_s3_client(
    config: &S3Config,
    cache_http: SharedHttpClient,
) -> Result<aws_sdk_s3::Client> {
    let mut builder = cache_routed(s3_config_builder(config, cache_http));

    if let Some(endpoint) = sdk_endpoint_url(config)? {
        builder = builder.endpoint_url(endpoint);
    }

    Ok(aws_sdk_s3::Client::from_conf(builder.build()))
}

/// Build the `aws_sdk_sqs::Client` used for `watch_directory`. Shares the
/// backend's HTTP client + static credentials, signs with the same region, and
/// targets the queue's own host (works for AWS `sqs.<region>.amazonaws.com` and
/// custom/S3-compatible SQS endpoints alike); the queue URL is passed per
/// operation. Retries are disabled (the watch loop owns its own retry cadence).
///
/// Deliberately carries NO [`PromotionEvidence`] interceptor, unlike the S3
/// client, and for two reasons that both point the same way.
///
/// The queue is a separate resource with its own policy, and often a separate
/// account: an SQS `403` is evidence about the queue, not about the object-store
/// credential. And [`vetoes_promotion`] judges the status line alone, so every
/// SQS `403` would advance the refusal epoch with nothing to distinguish a
/// denying queue policy from a refused signature — while the watch loop polls
/// continuously, which would leave the connection effectively unpromotable for
/// as long as the watch runs. That is the condition this mechanism exists to
/// end. A credential that is genuinely dead is refused on the S3 client too,
/// where it is seen.
pub(crate) fn build_sqs_client(
    config: &S3Config,
    credentials: SharedAwsCredentials,
    http: SharedHttpClient,
    queue_url: &str,
) -> Result<aws_sdk_sqs::Client> {
    let endpoint = sqs_endpoint_url(queue_url)?;
    let builder = aws_sdk_sqs::Config::builder()
        .behavior_version(BehaviorVersion::latest())
        .interceptor(ProductUserAgent(config.product_token.clone()))
        .http_client(http)
        .region(Region::new(config.signing_region().to_string()))
        .credentials_provider(SharedCredentialsProvider::new(credentials))
        .identity_cache(IdentityCache::no_cache())
        .retry_config(RetryConfig::disabled())
        .timeout_config(
            TimeoutConfig::builder()
                .operation_timeout(REQUEST_TIMEOUT)
                .operation_attempt_timeout(REQUEST_TIMEOUT)
                .connect_timeout(CONNECT_TIMEOUT)
                .build(),
        )
        .endpoint_url(endpoint);
    Ok(aws_sdk_sqs::Client::from_conf(builder.build()))
}

/// The `scheme://host[:port]` origin of an SQS queue URL, for the SDK endpoint.
fn sqs_endpoint_url(queue_url: &str) -> Result<String> {
    let parsed = url::Url::parse(queue_url).map_err(|err| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("S3 sqs_queue_url is not a valid URL: {err}"),
        )
    })?;
    let scheme = parsed.scheme();
    let host = parsed.host_str().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            "S3 sqs_queue_url must include a host",
        )
    })?;
    match parsed.port() {
        Some(port) => Ok(format!("{scheme}://{host}:{port}")),
        None => Ok(format!("{scheme}://{host}")),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::HashMap;

    use super::*;

    /// Exercise pooling before and after the Smithy poison callback on a
    /// persistent HTTP connection, shared by the direct and cache connectors.
    pub(crate) async fn assert_connection_poisoning(
        make_connector: impl FnOnce(&str) -> SharedHttpConnector,
        proxied: bool,
    ) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let accepted = Arc::new(AtomicUsize::new(0));
        let count = accepted.clone();
        let server = tokio::spawn(async move {
            let mut connections = tokio::task::JoinSet::new();
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                count.fetch_add(1, Ordering::SeqCst);
                connections.spawn(async move {
                    loop {
                        let mut head = Vec::new();
                        while !head.ends_with(b"\r\n\r\n") {
                            let mut byte = [0u8];
                            if stream.read_exact(&mut byte).await.is_err() {
                                return;
                            }
                            head.push(byte[0]);
                        }
                        if stream
                            .write_all(
                                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n",
                            )
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        let uri = format!("http://{addr}/");
        let connector = make_connector(&uri);
        let request = || {
            let capture = CaptureSmithyConnection::new();
            let mut request = HttpRequest::get(&uri).unwrap();
            request.add_extension(capture.clone());
            (request, capture)
        };
        let (first, first_capture) = request();
        drop(connector.call(first).await.unwrap());
        let first_meta = first_capture
            .get()
            .expect("connector registers a Smithy retriever");
        assert_eq!(first_meta.remote_addr(), Some(addr));
        assert!(format!("{first_meta:?}").contains(&format!("is_proxied: {proxied}")));

        let (second, second_capture) = request();
        drop(connector.call(second).await.unwrap());
        let second_meta = second_capture.get().unwrap();
        assert_eq!(
            second_meta.local_addr(),
            first_meta.local_addr(),
            "control: connection is pooled"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        second_meta.poison();

        let (third, third_capture) = request();
        drop(connector.call(third).await.unwrap());
        assert_ne!(
            third_capture.get().unwrap().local_addr(),
            first_meta.local_addr(),
            "poisoned connection must not be reused"
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 2);
        server.abort();
    }

    /// Gate each 4 MiB response block on consumption of the previous one.
    /// A transport that collects the body before returning deadlocks here.
    /// HTTP can split blocks into frames, so record logical blocks, not frames.
    pub(crate) async fn assert_response_streaming_invariant(
        make_connector: impl FnOnce(&str) -> SharedHttpConnector,
    ) {
        use ovstorage_plugin_test::streaming::{StreamingRecorder, assert_streaming_invariants};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        const CHUNKS: usize = 16;
        const CHUNK_SIZE: usize = 4 * 1024 * 1024;
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let uri = format!("http://{}/", listener.local_addr().unwrap());
        let (consumed, mut next) = tokio::sync::mpsc::channel::<()>(1);
        let server = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            socket
                .write_all(
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        CHUNKS * CHUNK_SIZE,
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            for i in 0..CHUNKS {
                socket.write_all(&vec![i as u8; CHUNK_SIZE]).await.unwrap();
                next.recv().await.expect("consumer acknowledges each block");
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        });
        let connector = make_connector(&uri);
        let recorder = StreamingRecorder::new();
        tokio::time::timeout(Duration::from_secs(10), async {
            let response = connector
                .call(HttpRequest::get(&uri).unwrap())
                .await
                .unwrap();
            let mut body = aws_smithy_types::byte_stream::ByteStream::new(response.into_body())
                .into_async_read();
            let mut block = vec![0; CHUNK_SIZE];
            for i in 0..CHUNKS {
                body.read_exact(&mut block).await.unwrap();
                recorder.record_arrival(block.len());
                assert!(
                    block.iter().all(|byte| *byte == i as u8),
                    "block order and contents"
                );
                recorder.record_release(block.len());
                consumed.send(()).await.unwrap();
            }
            assert_eq!(body.read(&mut [0]).await.unwrap(), 0);
            server.await.unwrap();
        })
        .await
        .expect("response must progress without collecting the entire body");
        assert_streaming_invariants(
            &recorder,
            CHUNKS,
            Duration::from_millis(20),
            Some(CHUNK_SIZE),
        );
    }

    #[tokio::test]
    async fn direct_response_streaming_invariant() {
        assert_response_streaming_invariant(|_| {
            SharedHttpConnector::new(VerifiedS3Connector::new(
                Arc::new(Matcher::builder().build()),
                s3_tls_config(),
                Some(Duration::from_secs(3)),
                Some(Duration::from_secs(3)),
            ))
        })
        .await;
    }

    #[tokio::test]
    async fn direct_connector_registers_smithy_connection_poisoning() {
        assert_connection_poisoning(
            |_| {
                SharedHttpConnector::new(VerifiedS3Connector::new(
                    Arc::new(Matcher::builder().build()),
                    s3_tls_config(),
                    Some(Duration::from_secs(3)),
                    Some(Duration::from_secs(3)),
                ))
            },
            false,
        )
        .await;
    }

    #[test]
    fn root_store_keeps_webpki_roots_when_native_load_is_empty() {
        let roots = s3_root_store_with_native(std::iter::empty(), &[] as &[String]);
        assert!(
            !roots.is_empty(),
            "bundled WebPKI roots must always be present"
        );
    }

    #[test]
    fn root_store_loads_native_roots_without_panicking() {
        let roots = s3_root_store();
        assert!(
            !roots.is_empty(),
            "bundled WebPKI roots must always be present"
        );
    }

    use aws_sdk_s3::config::http::HttpRequest;
    use aws_smithy_runtime_api::client::interceptors::context::Input;
    use ovstorage_plugin::{BackendId, ConfigValue, ResolvedTarget, StatOptions, address};
    use ovstorage_plugin_test::{
        CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer,
    };

    use crate::S3Backend;

    fn transmit_context(uri: &str) -> InterceptorContext {
        let mut context = InterceptorContext::new(Input::erase(()));
        context.set_request(HttpRequest::get(uri).expect("valid synthetic request URI"));
        context
    }

    fn invoke_content_cache_transmit(
        context: &mut InterceptorContext,
        cfg: &mut ConfigBag,
    ) -> std::result::Result<(), BoxError> {
        let mut context = BeforeTransmitInterceptorContextMut::from(context);
        ContentCacheTransmit.modify_request(&mut context, cfg)
    }

    #[test]
    fn content_cache_transmit_flips_https_and_marks_metadata() {
        let mut context = transmit_context("https://bucket.s3.example/object?versionId=7");
        invoke_content_cache_transmit(&mut context, &mut ConfigBag::base()).unwrap();

        let request = context.request().expect("request remains available");
        assert_eq!(request.uri(), "http://bucket.s3.example/object?versionId=7");
        assert_eq!(
            request.headers().get("cache-control"),
            Some("no-cache, no-store")
        );
    }

    #[test]
    fn content_cache_transmit_refuses_https_port_80_without_changing_the_authority() {
        let original = "https://bucket.s3.example:80/object";
        let mut context = transmit_context(original);
        let error =
            invoke_content_cache_transmit(&mut context, &mut ConfigBag::base()).unwrap_err();
        assert!(error.to_string().contains("80"));
        assert_eq!(context.request().unwrap().uri(), original);
    }

    #[test]
    fn content_cache_transmit_refuses_presign_query_marker_without_mutation() {
        let original =
            "https://bucket.s3.example/object?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=abc";
        let mut context = transmit_context(original);
        context
            .request_mut()
            .unwrap()
            .headers_mut()
            .insert("x-before", "unchanged");

        let error = invoke_content_cache_transmit(&mut context, &mut ConfigBag::base())
            .expect_err("presigning must be refused");
        assert!(error.to_string().contains("refuses presigning"));
        let request = context.request().expect("request remains available");
        assert_eq!(request.uri(), original);
        assert_eq!(request.headers().get("x-before"), Some("unchanged"));
        assert!(!request.headers().contains_key("cache-control"));
    }

    /// Acceptance is scoped to the operation that earned it, which is the whole
    /// reason the sink is a task-local rather than connection state.
    ///
    /// Asserted on the sinks directly rather than on `auth_state`, because that
    /// is what separates the two scopings: an accepted neighbour promotes the
    /// connection either way, so no state assertion can tell a per-operation
    /// sink from a connection-wide tally. Replacing this with connection-wide
    /// state would let a caller whose own operation never left the process — a
    /// `read`, which only presigns a URL — be vindicated by a neighbour's
    /// request, and under the broker those two are unrelated remote clients.
    #[tokio::test]
    async fn acceptance_does_not_cross_between_operations() {
        let earner = Arc::new(OperationEvidence::default());
        let neighbour = Arc::new(OperationEvidence::default());

        // Separate TASKS, not `join!` on one: the sink is a task-local, so two
        // futures interleaved on a single task would not exercise the isolation
        // this claims to pin. Under the broker these two are separate callers.
        let earning = tokio::spawn(with_operation_evidence(earner.clone(), async {
            tokio::task::yield_now().await;
            promotion::credit_operation_acceptance::<S3Evidence>();
        }));
        let neighbouring = tokio::spawn(with_operation_evidence(neighbour.clone(), async {
            tokio::task::yield_now().await;
            tokio::task::yield_now().await;
        }));
        earning.await.expect("the earner joins");
        neighbouring.await.expect("the neighbour joins");

        assert!(
            earner.saw_acceptance(),
            "control: the operation that made the request recorded it"
        );
        assert!(
            !neighbour.saw_acceptance(),
            "an operation that reached no request must not be vindicated by its \
             neighbour's"
        );
    }

    /// The acceptance rule and the veto rule lean deliberately opposite ways,
    /// and each arm here is a deployment that would otherwise be misjudged.
    #[test]
    fn acceptance_requires_an_origin_stamp_and_a_routed_verdict() {
        // A store answered: 2xx, and the verdicts only a routed, authenticated
        // request can reach.
        for status in [200, 204, 409, 412, 416] {
            assert!(
                proves_credentials(status, true),
                "{status} from the store proves the credential"
            );
        }
        // A WAF answering an unknown path, or a captive portal serving its own
        // page: same statuses, no S3 origin header, no proof.
        for status in [200, 409] {
            assert!(
                !proves_credentials(status, false),
                "{status} without an origin header proves nothing"
            );
        }
        // Refusals, outages, and a 404 — which S3 answers for a bucket that
        // does not exist without the signature deciding anything — prove
        // nothing however well stamped.
        for status in [401, 403, 404, 429, 500, 503] {
            assert!(
                !proves_credentials(status, true),
                "{status} is no proof of a working credential"
            );
        }
    }

    /// Every refusal shape is read from the status line, so none can be lost
    /// to a body that never arrives — and a `403` counts whether it is a
    /// refused signature or a scoped policy, because the two are not
    /// distinguishable where this judgment is made.
    #[test]
    fn any_400_401_or_403_vetoes_a_promotion() {
        assert!(vetoes_promotion(400), "S3 answers an expired token 400");
        assert!(vetoes_promotion(401), "a 401 is a refusal");
        assert!(
            vetoes_promotion(403),
            "a 403 might be a refused signature; withholding is the safe answer"
        );
        for status in [200, 204, 404, 409, 412, 416, 429, 500, 503] {
            assert!(!vetoes_promotion(status), "{status} is no refusal");
        }
        // Suppression does not narrow this set — see `EVIDENCE_SUPPRESSED` — so
        // there is no second predicate here to keep in step with it. The
        // behaviour under suppression is pinned end to end by
        // `a_refusal_heard_by_check_access_withholds_a_concurrent_promotion`.
    }

    /// The rule is an allow-list of origin verdicts. A stored entry replayed
    /// (`HIT`, `STALE`, `UPDATING`), a verdict this code cannot read, or any
    /// `Age` at all withholds acceptance; only a status meaning "the origin
    /// answered this request", or no cache header whatsoever, lets a response
    /// go on to prove the credential.
    #[test]
    fn only_an_origin_verdict_escapes_the_cache_served_rule() {
        for (value, served) in [
            ("HIT", true),
            ("STALE", true),
            ("UPDATING", true),
            ("SOMETHING-NEW", true),
            ("MISS", false),
            ("BYPASS", false),
            ("EXPIRED", false),
            ("REVALIDATED", false),
        ] {
            let status = CacheStatus {
                status: Some(value.to_string()),
                ..CacheStatus::default()
            };
            assert_eq!(served_from_cache(&status), served, "{value}");
        }
        assert!(
            !served_from_cache(&CacheStatus::default()),
            "no cache header at all is the origin answering through a transparent hop"
        );
        for value in ["0", "17", "not-a-number"] {
            let aged = CacheStatus {
                status: Some("MISS".to_string()),
                age: Some(value.to_string()),
                ..CacheStatus::default()
            };
            assert!(
                served_from_cache(&aged),
                "Age: {value} outranks a MISS label"
            );
        }
    }

    fn fixture_backend(endpoint: &str, cache: Option<&str>) -> S3Backend {
        let mut config = HashMap::new();
        config.insert("bucket".into(), ConfigValue::String("bkt".into()));
        config.insert("region".into(), ConfigValue::String("us-east-1".into()));
        config.insert("endpoint".into(), ConfigValue::String(endpoint.into()));
        config.insert(
            "compatibility_profile".into(),
            ConfigValue::String("custom".into()),
        );
        config.insert("force_path_style".into(), ConfigValue::Bool(true));
        if let Some(cache) = cache {
            config.insert(
                ovstorage_plugin::content_cache::URL_KEY.into(),
                ConfigValue::String(cache.into()),
            );
        }
        S3Backend::with_credentials(
            crate::config::parse_config(&config).expect("the fixture config parses"),
            AwsCredentials {
                access_key_id: "AKIATESTFIXTURE".into(),
                secret_access_key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY".into(),
                session_token: None,
            },
        )
        .expect("the fixture backend builds")
    }

    fn object_target() -> ResolvedTarget {
        ResolvedTarget {
            backend_id: BackendId("s3:s3://bkt/".into()),
            resolved_address: address::parse("s3://bkt/models/scene.usd").expect("address"),
        }
    }

    /// A stamped `HEAD` answer as an S3 origin sends it.
    fn origin_head() -> CannedHttpResponse {
        CannedHttpResponse::new("200 OK", "")
            .with_header("ETag", "\"scene\"")
            .with_header("x-amz-request-id", "origin-request")
    }

    /// Run one `stat` on `backend` under a fresh evidence sink and return what
    /// the sink saw alongside the operation's own outcome.
    async fn stat_under_evidence(backend: &S3Backend) -> (Arc<OperationEvidence>, Result<()>) {
        let evidence = Arc::new(OperationEvidence::default());
        let outcome = with_operation_evidence(
            evidence.clone(),
            backend.stat(object_target(), StatOptions::default(), None),
        )
        .await
        .map(|_info| ());
        (evidence, outcome)
    }

    /// Through the content cache a `HIT` is the origin's answer to an EARLIER
    /// request replayed with its `x-amz-request-id` intact, so the origin gate
    /// passes it — and one acceptance promotes irreversibly. The cache-routed
    /// client therefore withholds acceptance on anything the cache served
    /// itself, keeps counting refusals, and leaves the direct client untouched:
    /// an origin that happens to stamp a cache header (a CDN in front of an
    /// S3-compatible endpoint) still proves the credential there.
    #[tokio::test]
    async fn a_cache_hit_records_no_acceptance_while_a_cached_refusal_still_counts() {
        let origin = ScriptedHttpServer::spawn(origin_head());
        let relay = || ProxyMode::Relay {
            upstream: origin.endpoint().to_string(),
        };
        // Only an `https` origin takes the cache route; the relay serves this
        // spelling of it from the plain-HTTP fixture.
        let logical_https_endpoint = origin.endpoint().replacen("http://", "https://", 1);

        let hit = ScriptedForwardProxy::spawn(relay()).inject_header("X-Cache-Status", "HIT");
        let cached = fixture_backend(&logical_https_endpoint, Some(hit.endpoint()));
        let (evidence, outcome) = stat_under_evidence(&cached).await;
        outcome.expect("a cache hit still serves the stat");
        assert_eq!(hit.hits(), 1, "control: the request went through the cache");
        assert!(
            !evidence.saw_acceptance(),
            "a replayed entry proves nothing about this connection's credential"
        );
        assert_eq!(
            cached.refusal_epoch(),
            0,
            "a served hit is no refusal either"
        );

        let miss = ScriptedForwardProxy::spawn(relay()).inject_header("X-Cache-Status", "MISS");
        let fetched = fixture_backend(&logical_https_endpoint, Some(miss.endpoint()));
        let (evidence, outcome) = stat_under_evidence(&fetched).await;
        outcome.expect("a miss is served by the origin");
        assert!(
            evidence.saw_acceptance(),
            "control: the origin answering through the cache is an acceptance"
        );

        let cached_refusal = ScriptedForwardProxy::spawn(ProxyMode::Canned(
            CannedHttpResponse::xml("403 Forbidden", "<Error/>")
                .with_header("x-amz-request-id", "origin-request"),
        ))
        .inject_header("X-Cache-Status", "HIT");
        let refused = fixture_backend(&logical_https_endpoint, Some(cached_refusal.endpoint()));
        let (evidence, outcome) = stat_under_evidence(&refused).await;
        outcome.expect_err("a 403 fails the stat");
        assert!(!evidence.saw_acceptance());
        assert_eq!(
            refused.refusal_epoch(),
            1,
            "a refusal the cache replays still withholds promotion: withholding is the \
             recoverable direction"
        );

        let fronted = ScriptedHttpServer::spawn(origin_head().with_header("X-Cache-Status", "HIT"));
        let direct = fixture_backend(fronted.endpoint(), None);
        let (evidence, outcome) = stat_under_evidence(&direct).await;
        outcome.expect("the direct client is served");
        assert!(
            evidence.saw_acceptance(),
            "the direct client's judgment does not change: it reads no cache header"
        );
    }
}
