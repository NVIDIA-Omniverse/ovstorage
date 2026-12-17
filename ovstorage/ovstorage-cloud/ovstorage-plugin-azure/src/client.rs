// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Async Azure REST client used by `backend.rs`.
//!
//! Owns a content-cache client for cache-routed storage reads and a direct
//! async `reqwest::Client` for everything else, and applies whichever
//! credential the connection resolved to: Shared Key signing, Bearer header
//! from Entra OAuth2, or a SAS token appended to the URL. Requests outside the
//! data path (single-shot `Put Blob`, `Get Blob Properties`, `Set Blob
//! Metadata`, `List Blobs`, `Put Block List`, HNS path operations) flow
//! through here. Stage-block uploads escape this client because they are
//! delegated to the host follower as `WriteRedirect`s; only the commit hop
//! returns to this client.

use std::sync::Arc;
use std::time::Duration;

// Re-exported so the rest of the crate names it through `crate::client`.
pub(crate) use ovstorage_plugin::connection::promotion::OperationEvidence;
use ovstorage_plugin::connection::promotion::{self, EvidenceScope, RefusalEpoch};
use ovstorage_plugin::content_cache::{
    CacheStatus, ContentCache, RequestClass, Route, route_label,
};
use ovstorage_plugin::{ConnectionId, Error, ErrorCode, ErrorContext, RedactedUrl, Result};
use reqwest::header::{HeaderMap as ReqHeaderMap, HeaderName, HeaderValue};
use reqwest::{Client, Method, RequestBuilder, Response};

use crate::auth::{AuthSource, AzureAuth};
use crate::content_cache;
use crate::parse::HeaderMap;
use crate::signing::{
    DEFAULT_SAS_VERSION, SharedKeyRequest, shared_key_authorization_value, shared_key_signature,
    shared_key_string_to_sign,
};

const X_MS_VERSION: &str = "x-ms-version";
const X_MS_DATE: &str = "x-ms-date";

/// Azure error codes (the `x-ms-error-code` response header) that prove the
/// *credentials themselves* were rejected. Azure answers both a bad Shared
/// Key signature and a valid-but-unauthorized principal with HTTP 403, so the
/// status alone cannot distinguish them — the error code can:
/// `AuthenticationFailed` / `InvalidAuthenticationInfo` mean the signature or
/// token was refused; `AuthorizationPermissionMismatch` / RBAC denials mean
/// the caller authenticated but is scoped.
///
/// Scope of the parking guarantee (same as s3): only a
/// **cryptographically/token-rejected** credential parks. A policy-dead yet
/// valid credential (RBAC deny, scoped SAS) PASSES verify, reports
/// `Authenticated`, and fails at the data path — the deliberate
/// lenient-verify trade. A caller-supplied SAS whose `se=` expiry has passed
/// is rejected by the service with `AuthenticationFailed`, so it parks.
const CREDENTIAL_REJECTION_CODES: &[&str] = &["AuthenticationFailed", "InvalidAuthenticationInfo"];

/// Whether a response could only have been produced for a request the service
/// AUTHENTICATED — the evidence `AzureLayer::recover` promotes a parked
/// connection on.
///
/// This is not the negation of [`is_credential_rejection`], and collapsing the
/// two would be wrong in a way that matters. They are duals with opposite
/// biases: `verify` asks whether the credential was REFUTED and is
/// deliberately lenient, so an outage or a throttle leaves a connection
/// usable. This asks whether the credential was PROVEN, and has to be strict
/// for the mirror-image reason — a 503 from a front door, a throttle, or a
/// request malformed enough to be rejected before anything looked at the
/// signature says nothing about the credential, and promoting on one would
/// report `Authenticated` for a connection that has proven nothing.
fn proves_credentials(status: u16, headers: &HeaderMap) -> bool {
    let error_code = headers.first("x-ms-error-code");
    if is_credential_rejection(status, error_code) {
        return false;
    }
    // Origin evidence first. Azure Storage and Azurite stamp `x-ms-request-id`
    // on every response, success and error alike, so an answer without one did
    // not come from the service: an SSO portal or captive proxy returning its
    // own 200, a WAF in front of a private endpoint answering an unknown path
    // with a bare 404, a Front Door default page. Each would otherwise promote
    // a connection whose credential the service never saw, and for a driver
    // with no refresh nothing could undo it.
    //
    // This excludes accidents, not adversaries — anything able to answer for
    // `https://…blob.core.windows.net` is already terminating TLS and can add a
    // header. It is a sanity check on where the answer came from, not proof of
    // origin.
    if headers.first("x-ms-request-id").is_none() {
        tracing::debug!(
            plugin = "azure",
            status,
            "azure: response carries no x-ms-request-id; not counting it as \
             acceptance"
        );
        return false;
    }
    // The status half is `promotion::status_is_routed_verdict`, shared with the
    // gcs and s3 plugins, which is also where the deliberate exclusion of `404`
    // is argued — and with no refresh on this driver, a report built on a 404
    // would never correct itself. There is no 3xx arm in that set: this client
    // follows redirects, so one never surfaces here, and the conditional GETs
    // that could produce a 304 run on the host-performed SAS redirect, which
    // never reaches this judgment. Everything it excludes proves nothing here
    // either — including 403. A 403 is usually an RBAC denial, which does mean
    // the caller was identified first, but not reliably enough to authenticate
    // on: a proxy can strip `x-ms-error-code`, and Azurite reports a FAILED
    // SIGNATURE as `403 AuthorizationFailure`, which is not in the rejection
    // list and would otherwise read as proof. A connection whose every
    // operation is refused simply stays parked, which is the honest answer — we
    // have evidence of refusal, not of authentication.
    promotion::status_is_routed_verdict(status)
}

/// Whether an Entra token failure is the IdP REFUSING the grant.
///
/// One rule, and both consumers want it — `AzureDriver::verify`, which parks a
/// connection on it, and the promotion veto (`AzureAuth::credential_refused`
/// and the connection's refusal epoch), which withholds a promotion on it.
/// That is unusual in this file, where the storage pair
/// ([`is_credential_rejection`] lenient, [`vetoes_promotion`] broad) leans
/// deliberately opposite ways. **The difference is evidence, and it does not
/// generalize back to them.** A storage response carries `x-ms-error-code`,
/// which separates a refused CREDENTIAL from an authorization SCOPE verdict
/// (see [`AUTHORIZATION_SCOPE_CODES`]), so leniency there is informed and the
/// split is worth its cost. A token response carries no field that separates
/// permanent from retryable — see below — so the token path has nothing to be
/// lenient WITH.
///
/// The costs then settle which way the single rule leans, and they point the
/// same way. `ConnectionSet::note_backend_accepted` promotes a parked
/// connection as soon as one of its operations is accepted, and no operation
/// is gated on `auth_state`, so a connection parked in error stays fully usable
/// and clears itself on its next accepted request. (`AuthFailed` is latched
/// rather than healed, but the data path never reaches it: `park` is called
/// only from registration and refresh paths.) A false PASS has no path back at
/// all — `verify` returning `Ok` commits `Authenticated`, and the data path
/// never parks a connection whatever an operation returns, while `refresh` is
/// `Unsupported` and `update_connection_credentials` is refused. So a wrong
/// park costs a reporting window and a wrong pass is permanent.
///
/// **And the code cannot narrow it.** No Entra OAuth error discriminates
/// permanence: `invalid_client` carries `AADSTS700211`, a federated credential
/// that has not replicated yet and that Microsoft documents as retryable, and
/// also an expired workload assertion; `invalid_request` carries `AADSTS70021`,
/// the permanent half of that same condition. The only discriminator is the
/// `AADSTS` number in `error_description`, which is free text this plugin
/// deliberately does not parse or propagate. So the status is what is left, and
/// any refused grant counts whatever code rode along with it.
///
/// A throttle, an outage, or a transport failure is not a refusal in either
/// direction. An unreadable federated token file is.
pub(crate) fn entra_reason_is_grant_refusal(reason: &str) -> bool {
    if reason == "federated_token_file_unreadable" {
        return true;
    }
    let Some(rest) = reason.strip_prefix("entra_status_") else {
        return false;
    };
    let status = match rest.split_once('/') {
        Some((status, _code)) => status,
        None => rest,
    };
    matches!(status, "400" | "401")
}

/// Whether a response should VETO a promotion, and deliberately BROADER than
/// [`is_credential_rejection`] — the two are not interchangeable, and a new
/// call site has to pick between them on the question being asked, not on
/// which name reads better.
///
/// They lean opposite ways on purpose.
/// `verify` asks "was this credential definitively REFUTED?" and is lenient, so
/// an ambiguous refusal does not park a connection that works. This asks "might
/// this credential have been refused?" and is conservative, because its only
/// power is to WITHHOLD a promotion — the cost of a false positive is a
/// connection that stays parked until its next clean operation, and the cost of
/// a false negative is a connection reporting `Authenticated` with a dead
/// credential that nothing can clear.
///
/// So any 401 counts, and any 403 that is not an affirmative
/// authorization-SCOPE verdict counts: Azurite reports a failed signature as
/// `403 AuthorizationFailure`, and a proxy can strip `x-ms-error-code`
/// entirely, neither of which is in the rejection list `verify` uses.
fn vetoes_promotion(status: u16, error_code: Option<&str>) -> bool {
    if is_credential_rejection(status, error_code) {
        return true;
    }
    match status {
        401 => true,
        // An absent or unrecognized code is no scope verdict, so it vetoes.
        403 => !is_authorization_scope_verdict(error_code),
        _ => false,
    }
}

/// Whether a 403's `x-ms-error-code` says the caller WAS identified and then
/// found to be scoped.
fn is_authorization_scope_verdict(error_code: Option<&str>) -> bool {
    error_code.is_some_and(|code| {
        AUTHORIZATION_SCOPE_CODES
            .iter()
            .any(|scope| code.eq_ignore_ascii_case(scope))
    })
}

/// Azure error codes that mean the caller WAS identified and then found to be
/// scoped — authorization, not authentication. Only these keep a 403 from
/// vetoing a promotion.
const AUTHORIZATION_SCOPE_CODES: &[&str] = &[
    "AuthorizationPermissionMismatch",
    "AuthorizationResourceTypeMismatch",
    "AuthorizationServiceMismatch",
    "AuthorizationSourceIPMismatch",
    "AuthorizationProtocolMismatch",
    "InsufficientAccountPermissions",
];

/// Whether a response is the service refusing the CREDENTIAL itself, rather
/// than answering a request signed with it.
///
/// One function because there is one judgment, and every consumer that needs
/// "was this credential itself refused?" asks it here. Kept as one function
/// rather than several matching ones because the failure of a second copy is
/// silent — a copy that gates the code check on 403 while another applies it to
/// any status lets a `400 InvalidAuthenticationInfo` read as acceptance and
/// promote a connection whose credential has just been refused.
///
/// The status is not the discriminator: Azure answers both a bad Shared Key
/// signature and a valid-but-unauthorized principal with 403, so the
/// `x-ms-error-code` decides, whatever status carries it. A bare 401 is a
/// refusal on its own.
pub(crate) fn is_credential_rejection(status: u16, error_code: Option<&str>) -> bool {
    status == 401
        || error_code.is_some_and(|code| {
            CREDENTIAL_REJECTION_CODES
                .iter()
                .any(|rejection| code.eq_ignore_ascii_case(rejection))
        })
}

pub(crate) struct AzureRequest<'a> {
    pub method: Method,
    /// How the content cache treats this request, named by the call site.
    ///
    /// Never derived from `method` or `url`. The URL shapes that could stand
    /// in for it — a `dfs` host label, a `comp=` or `restype=` query key —
    /// belong to the public cloud's hostnames rather than to the request, and
    /// a private-link `dfs_endpoint`, an emulator, or a loopback override has
    /// none of them; a change-feed chunk read has exactly the URL shape of a
    /// blob body. Only the code that builds the request knows whether it is
    /// a listing, a property probe, a write, or a body it wants cached.
    pub class: RequestClass,
    pub url: String,
    pub canonical_path: &'a str,
    pub canonical_query: Vec<(String, String)>,
    pub extra_headers: Vec<(String, String)>,
    pub content_type: Option<String>,
    pub content_md5: Option<String>,
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
    pub range: Option<String>,
    pub body: Option<Vec<u8>>,
}

pub(crate) struct AzureResponse {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
    /// Whether a redirect led the request to another origin, which gave
    /// this answer. Such an origin's URL is its own: nothing about the
    /// request that was asked for (a version pin, say) is known to hold for
    /// it, so a caller that needs it to hold checks the answer.
    pub answered_elsewhere: bool,
    /// The version the request was pinned to as it went on the wire: the
    /// `versionid` of the first request's URL, with a SAS that names one
    /// already applied. `None` means the request carried no version
    /// selector. Repeated selectors with one value (the address's and the
    /// SAS's) are `Some` of that value; selectors that disagree never get
    /// this far, because the request is refused before it is sent. This is
    /// the pin a redirect hop is held to ([`keeps_version_pin`]), so an
    /// answer is held to the same one.
    pub pinned_version: Option<String>,
}

impl AzureResponse {
    pub fn ok(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    pub fn body_str(&self) -> Result<&str> {
        std::str::from_utf8(&self.body).map_err(|e| {
            Error::new(
                ErrorCode::Internal,
                format!("Azure response body is not valid UTF-8: {e}"),
            )
        })
    }
}

#[derive(Clone)]
pub(crate) struct AzureClient {
    /// The content-cache route, when one is configured.
    cache_http: Option<content_cache::CacheClient>,
    /// The direct client. It builds every request and carries every one that
    /// does not take the content cache.
    control_http: Client,
    auth: Arc<AzureAuth>,
    account: String,
    /// The containers this connection addresses, each as the URL its
    /// requests start with (`{endpoint}/{container}`, the endpoint's own
    /// path included). A redirected Shared Key read is signed again only
    /// inside the one it started in ([`Self::shared_key_hop_in_scope`]).
    shared_key_scopes: Vec<reqwest::Url>,
    /// Bumped when the service refuses this connection's credential on a
    /// request this process made. Shared across clones, because a clone — the
    /// change-feed client — signs with the same credential.
    ///
    /// A refusal answered to a REDIRECT the host followed is not counted, and
    /// cannot be: on `read` the follower never reports back, and on `write` the
    /// reported status is caller-supplied, which under the broker means a
    /// remote client could type it. Honouring that would let anyone with write
    /// access hold an operator's shared connection in `AwaitingAuth` at will —
    /// the same reason a reported 2xx is not counted as acceptance. So a
    /// redirect-only operation contributes no evidence in either direction.
    ///
    /// The two halves of the evidence are deliberately scoped differently.
    /// **Acceptance is per-operation**: only a request an operation made itself
    /// may vindicate it, or a caller whose work never reached the service is
    /// promoted by a neighbour's traffic. **Refusal is per-connection**: the
    /// credential is one object, so a refusal answered to anyone condemns it
    /// for everyone, and an operation that merely avoided hearing the bad news
    /// must not be promoted on the strength of that.
    ///
    /// Being an epoch rather than a tally, it also catches refusals belonging to
    /// no operation at all — a change-feed poll's — which a per-operation sink
    /// discards by construction.
    refusal_epoch: RefusalEpoch,
}

/// Which refusal shapes on this request may veto a connection promotion.
///
/// Only [`AzureClient::send_advisory`] passes `CredentialOnly`, and only for a
/// request whose failure the caller ignores.
#[derive(Clone, Copy, PartialEq, Eq)]
enum RefusalScope {
    /// Every shape [`vetoes_promotion`] recognises. This is what an ordinary
    /// request gets, and it is the safe default: the caller read the answer.
    Any,
    /// Only the narrow [`is_credential_rejection`] rule — a `401`, or a `403`
    /// carrying `AuthenticationFailed` or `InvalidAuthenticationInfo`, which
    /// together mean the service verified the signature and rejected it. The
    /// shapes dropped relative to `Any` are a `403 AuthorizationFailure` and a
    /// `403` whose code was stripped, which is what a firewall or an
    /// unpublished private endpoint answers.
    ///
    /// (`is_credential_rejection` is a strict subset of `vetoes_promotion` —
    /// the latter opens by delegating to it — so this arm can only ever veto
    /// less, never differently.)
    CredentialOnly,
}

/// Whether this request reached its answer without being redirected at all.
///
/// Azure needs the stricter question its gcs sibling does not, because two of
/// its three credential shapes are bound to the URL rather than carried in a
/// path-independent header: `AuthSource::SharedKey` signs an HMAC over the
/// canonical path and query, and `AuthSource::Sas` puts the credential IN the
/// query string. A hop of ANY kind therefore invalidates the credential — a
/// same-origin path rewrite re-sends a `SharedKey` signature that does not cover
/// the resource it landed on, and a cross-origin hop is sent without the header.
/// (A SAS survives a cross-origin hop verbatim, being in the query rather than a
/// header, which is another way of saying the header is not what decides this.)
///
/// It is recorded per hop rather than inferred from the final URL, and that is
/// the whole point: a chain that leaves and comes back ENDS on the URL we
/// signed, and is sent its credential again there (the `Authorization`
/// header, or the SAS, which [`reapply_sas`] adds to a hop on the account's
/// origin, and a `SharedKey` signature computed again for the hop), but
/// the resource that hop names is the redirecting server's choice, not the
/// one the operation asked about, so its answer is not evidence about the
/// operation's request.
fn note_redirected() {
    let _ = REDIRECTED.try_with(|redirected| redirected.set(true));
}

/// Run `future` watching for any redirect; returns the outcome alongside
/// whether the request reached its answer unredirected.
async fn watching_redirects<T>(future: impl std::future::Future<Output = T>) -> (T, bool) {
    let redirected = std::cell::Cell::new(false);
    REDIRECTED
        .scope(redirected, async move {
            let outcome = future.await;
            let unredirected = !REDIRECTED.with(|redirected| redirected.get());
            (outcome, unredirected)
        })
        .await
}

tokio::task_local! {
    /// Set by the redirect chain on every hop it follows.
    static REDIRECTED: std::cell::Cell<bool>;

    /// The evidence sink belonging to the operation running on this task.
    ///
    /// Installed by `AzureLayer`'s witness around the operation future and read
    /// by [`AzureClient::send`]. Absent for work that belongs to no operation —
    /// the change-feed producer task, the background token refresh — and a
    /// verdict recorded nowhere can vindicate nothing, which is the safe way
    /// round.
    static OPERATION_EVIDENCE: Arc<OperationEvidence>;
}

/// This plugin's acceptance sink, naming [`OPERATION_EVIDENCE`] for the shared
/// [`promotion`] machinery.
///
/// The sink is scoped this tightly because a connection is one `AzureClient`
/// shared by every operation running against it, and under the broker those are
/// unrelated remote callers. A connection-wide tally would let a caller whose
/// own operation never reached the service — a flat-namespace `read` that only
/// mints a redirect — be vindicated by a neighbour's request. A wrong promotion
/// is unrecoverable: Azure has no `refresh`, and `update_connection_credentials`
/// is refused because credentials are frozen.
///
/// Refusal is not recorded in the sink at all. It belongs to the connection —
/// see [`AzureClient::refusal_epoch`] — because the credential is one object
/// and a refusal answered to anyone condemns it for everyone.
pub(crate) struct AzureEvidence;

impl EvidenceScope for AzureEvidence {
    fn sink() -> &'static tokio::task::LocalKey<Arc<OperationEvidence>> {
        &OPERATION_EVIDENCE
    }
}

/// Run `future` with `evidence` installed as the operation's acceptance sink.
pub(crate) async fn with_operation_evidence<T>(
    evidence: Arc<OperationEvidence>,
    future: impl std::future::Future<Output = T>,
) -> T {
    promotion::with_operation_evidence::<AzureEvidence, _>(evidence, future).await
}

/// Credit an acceptance to the operation running on this task, if any.
///
/// Work that belongs to no operation — the change-feed producer task, the
/// background token refresh — credits nothing, and an acceptance recorded
/// nowhere vindicates nobody. Refusals are not routed through here at all:
/// they go to the connection-wide epoch, so the ones this task-local would
/// have dropped still veto.
fn credit_operation_acceptance() {
    promotion::credit_operation_acceptance::<AzureEvidence>();
}

/// Total time the data-path and control clients allow one request, from
/// sending it to the end of its body.
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

impl AzureClient {
    pub fn new(
        account: String,
        auth: AzureAuth,
        product_token: Option<&str>,
        cache: Option<ContentCache>,
        cache_connect_timeout: Duration,
    ) -> Result<Self> {
        fn builder(product_token: Option<&str>) -> reqwest::ClientBuilder {
            let mut builder = ovstorage_http::client_builder()
                .timeout(REQUEST_TIMEOUT)
                // The client follows nothing by itself. `send_following_redirects`
                // follows under the shared rule
                // (`ovstorage_plugin::redirect_chain`), which decides hop by hop
                // what a request carries: reqwest's own following drops
                // `Authorization` only when host or port changes, forwards
                // every `x-ms-*` header wherever the chain goes, and never
                // restores a credential when the chain returns.
                .redirect(reqwest::redirect::Policy::none());
            if let Some(token) = product_token {
                builder = builder.user_agent(token);
            }
            builder
        }

        let control_http = builder(product_token).http1_only().build().map_err(|e| {
            Error::new(
                ErrorCode::Internal,
                format!("failed to build Azure HTTP client: {e}"),
            )
        })?;
        // Without a cache every request is direct, on the control client.
        let cache_http = cache
            .as_ref()
            .map(|cache| {
                content_cache::CacheClient::with_connect_timeout(
                    builder(product_token),
                    cache,
                    cache_connect_timeout,
                )
            })
            .transpose()?;
        let auth = Arc::new(auth);
        let refusal_epoch = RefusalEpoch::default();
        // Proactively refresh OAuth bearers at ~90% of TTL so
        // long-lived processes don't hit `Unauthenticated` mid-RPC.
        // No-op for SharedKey/SAS/Anonymous sources (nothing to
        // refresh). The task holds only `Weak<AzureAuth>` and aborts
        // on `Drop` of the last `Arc`.
        auth.install_background_refresh(AzureAuth::DEFAULT_REFRESH_INTERVAL);
        Ok(Self {
            cache_http,
            control_http,
            auth,
            account,
            shared_key_scopes: Vec::new(),
            refusal_epoch,
        })
    }

    /// The same client, told which containers its connection addresses:
    /// each scope is `{endpoint}/{container}` as the request builders write
    /// it. Without any, a redirected Shared Key request is signed again only
    /// for the exact path and query it started with.
    pub(crate) fn with_shared_key_scopes(
        mut self,
        scopes: impl IntoIterator<Item = String>,
    ) -> Result<Self> {
        self.shared_key_scopes = scopes
            .into_iter()
            .map(|scope| {
                reqwest::Url::parse(&scope).map_err(|error| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        format!("Azure container URL does not parse: {error}"),
                    )
                })
            })
            .collect::<Result<_>>()?;
        Ok(self)
    }

    pub fn auth(&self) -> &AzureAuth {
        &self.auth
    }

    /// The connection's refusal epoch. A witness snapshots it and requires it
    /// unchanged: any refusal that lands while an operation runs vetoes that
    /// operation's promotion, whichever operation — or none — provoked it.
    pub fn refusal_epoch(&self) -> u64 {
        self.refusal_epoch.get()
    }

    fn note_refusal(&self) {
        self.refusal_epoch.bump();
    }

    /// Whether the IdP has refused a grant for this connection's credential
    /// and has not since issued one. See `AzureAuth::credential_refused`.
    pub fn credential_refused(&self) -> bool {
        self.auth.credential_refused()
    }

    /// Acquire an Entra bearer token, advancing the connection's refusal epoch
    /// when the IdP refuses the grant.
    ///
    /// **Every data-path bearer acquisition goes through here**, including the
    /// ones that mint a token for a redirect handout rather than for a request
    /// this client sends. The IdP refuses before any storage response exists,
    /// so a refusal it returns is the only trace of that refusal anywhere: an
    /// operation whose earlier request was accepted — an HNS `read`'s kind
    /// preflight, say — and whose token then fails because the client secret
    /// was rotated would otherwise look like an operation with an acceptance
    /// and no refusal, and promote a connection whose credential had just
    /// died. Routing the acquisition through one place is what stops the next
    /// call site from having to know that.
    pub async fn bearer_token(&self) -> Result<String> {
        match self.auth.bearer_token().await {
            Ok(bearer) => Ok(bearer),
            Err(error) => {
                let reason = match error.context() {
                    Some(ErrorContext::Auth { reason, .. }) => reason.as_deref().unwrap_or(""),
                    _ => "",
                };
                if entra_reason_is_grant_refusal(reason) {
                    self.note_refusal();
                }
                Err(error)
            }
        }
    }

    #[allow(dead_code)]
    pub fn account(&self) -> &str {
        &self.account
    }

    /// Send a request, signing it with whichever auth the connection resolved to.
    ///
    /// A refusal here is evidence, in every shape [`vetoes_promotion`]
    /// recognises: this caller read the answer, so a refusal it got is a
    /// refusal that mattered. (The caller need not be an operation — the
    /// change-feed poller uses this too, and its refusals are exactly the ones
    /// a per-operation sink would drop.)
    pub async fn send(&self, req: AzureRequest<'_>) -> Result<AzureResponse> {
        self.send_with(req, RefusalScope::Any).await
    }

    /// Send an ADVISORY request — one whose failure changes nothing the caller
    /// does — and do not let its refusal veto a promotion.
    ///
    /// The distinction is not about the request, it is about the caller. A
    /// caller that proceeds identically whether the request succeeded or failed
    /// has, by construction, not depended on the answer; letting that answer
    /// condemn the connection's credential makes a request nobody needed into a
    /// verdict everybody pays for. The refusal epoch is connection-wide, so the
    /// cost lands on concurrent operations that never issued the probe.
    ///
    /// It matters most where an advisory probe reaches a DIFFERENT endpoint
    /// from the work: the HNS kind preflight signs against the `dfs` host while
    /// `read` hands back a `blob` URL, and Azure provisions private endpoints
    /// per sub-resource, so an account reachable on `blob` alone answers the
    /// public `dfs` host with `403 AuthorizationFailure`. That is a statement
    /// about which endpoints are published, not about the credential.
    ///
    /// **Only the AMBIGUOUS refusals are dropped.** A `401`, or a `403`
    /// carrying `AuthenticationFailed` or `InvalidAuthenticationInfo`, says the
    /// service verified the signature and rejected it — that is host-independent
    /// and still vetoes, because the alternative is losing the very guarantee
    /// the connection-wide epoch exists for: a credential that dies between a
    /// neighbour's acceptance and its promotion, seen by nobody but this probe.
    /// What is dropped is the wider net `vetoes_promotion` casts — a
    /// `403 AuthorizationFailure`, or a `403` whose code a proxy stripped —
    /// which is what an unpublished endpoint answers.
    ///
    /// **Acceptance is still credited.** A service that answers a signed
    /// request authenticated it, whichever host it was, and that is the same
    /// proof any other accepted request carries.
    ///
    /// **Only this caller is advisory.** `stat`'s hierarchical branch and
    /// `list` on a hierarchical namespace also reach the `dfs` host, and they
    /// keep the broad net deliberately: they read the answer, so a refusal they
    /// get is an operation that genuinely failed, and the pessimistic rule is
    /// the right one for a caller that depended on it.
    ///
    /// Three residuals, recorded rather than solved. An intermediary that strips
    /// `x-ms-error-code` turns a real `AuthenticationFailed` into a bare 403,
    /// which this drops — the same margin [`vetoes_promotion`] spends its
    /// breadth on, and the trade is that starvation is certain while this needs
    /// a header-stripping proxy AND a rotation in the same window. And Azurite
    /// reports a failed signature as `403 AuthorizationFailure`; production
    /// Azure answers that with `AuthenticationFailed` and reserves
    /// `AuthorizationFailure` for a firewall or network-rule denial, and
    /// Azurite exposes no `dfs` endpoint for this probe to reach at all outside
    /// a test override. And the probe's own caller bounds it well inside this
    /// client's timeout, so a refusal whose headers land after that deadline is
    /// one this probe gives up on rather than witnesses.
    ///
    /// All three are the same trade. This probe is one witness among a
    /// connection's traffic, not the guarantee itself: a service that refuses a
    /// credential refuses the operations that depend on it too, and those go
    /// through [`AzureClient::send`], where the broad net still catches them.
    pub async fn send_advisory(&self, req: AzureRequest<'_>) -> Result<AzureResponse> {
        self.send_with(req, RefusalScope::CredentialOnly).await
    }

    async fn send_with(
        &self,
        req: AzureRequest<'_>,
        refusal: RefusalScope,
    ) -> Result<AzureResponse> {
        let date = httpdate::fmt_http_date(std::time::SystemTime::now());
        let mut headers: Vec<(String, String)> = Vec::new();
        headers.push((X_MS_VERSION.into(), DEFAULT_SAS_VERSION.into()));
        headers.push((X_MS_DATE.into(), date));
        for (name, value) in &req.extra_headers {
            headers.push((name.clone(), value.clone()));
        }

        let body_len = req.body.as_ref().map(|b| b.len() as u64).unwrap_or(0);
        let mut url = req.url.clone();

        // Azure signs conditional headers exactly as they appear on the wire,
        // and it requires RFC 7232 entity-tag quoting on them. Quote ONCE here
        // so the Shared Key string-to-sign and the emitted header can never
        // disagree: signing the raw etag while sending the quoted one produced
        // `AuthenticationFailed` / "The MAC signature found in the HTTP request
        // ... is not the same as any computed signature" on every SharedKey
        // request carrying an If-Match -- `update_metadata` being the one the
        // integration suite hits. `quote_etag` is a no-op on an already-quoted
        // value.
        let if_match_header = req.if_match.as_deref().map(crate::backend::quote_etag);
        // `If-None-Match: *` is the only wildcard the no-overwrite path uses;
        // everything else is an entity-tag that must round-trip through
        // `quote_etag`.
        let if_none_match_header = req.if_none_match.as_deref().map(|value| {
            if value == "*" {
                value.to_string()
            } else {
                crate::backend::quote_etag(value)
            }
        });

        match self.auth.source() {
            AuthSource::Sas { sas_token } => {
                let separator = if url.contains('?') { '&' } else { '?' };
                url.push(separator);
                url.push_str(sas_token);
            }
            AuthSource::SharedKey { account_key_bytes } => {
                let signing_request = SharedKeyRequest {
                    method: req.method.as_str(),
                    account: &self.account,
                    canonical_path: req.canonical_path,
                    canonical_query: &req.canonical_query,
                    headers: &headers,
                    content_length: if body_len == 0 { None } else { Some(body_len) },
                    content_type: req.content_type.as_deref(),
                    content_md5: req.content_md5.as_deref(),
                    if_match: if_match_header.as_deref(),
                    if_none_match: if_none_match_header.as_deref(),
                    range: req.range.as_deref(),
                };
                let canonical = shared_key_string_to_sign(&signing_request);
                let signature = shared_key_signature(account_key_bytes, &canonical)?;
                let auth_value = shared_key_authorization_value(&self.account, &signature);
                headers.push(("Authorization".into(), auth_value));
            }
            AuthSource::Oauth2ClientSecret { .. } | AuthSource::Oauth2Federated { .. } => {
                let bearer = self.bearer_token().await?;
                headers.push(("Authorization".into(), format!("Bearer {bearer}")));
            }
            AuthSource::Anonymous => {}
        }

        let mut builder: RequestBuilder = self.control_http.request(req.method.clone(), &url);
        if let Some(content_type) = req.content_type.as_deref() {
            builder = builder.header("Content-Type", content_type);
        }
        if let Some(content_md5) = req.content_md5.as_deref() {
            builder = builder.header("Content-MD5", content_md5);
        }
        // Both quoted above, so these are byte-identical to what was signed.
        if let Some(if_match) = if_match_header.as_deref() {
            builder = builder.header("If-Match", if_match);
        }
        if let Some(if_none_match) = if_none_match_header.as_deref() {
            builder = builder.header("If-None-Match", if_none_match);
        }
        if let Some(range) = req.range.as_deref() {
            builder = builder.header("Range", range);
        }
        builder = builder.headers(to_reqwest_headers(&headers)?);
        if let Some(body) = req.body {
            let empty = body.is_empty();
            builder = builder.body(body);
            if empty && matches!(req.method, Method::PUT | Method::POST | Method::PATCH) {
                // See below: a zero-length body is omitted from the wire just
                // like an absent one, so it needs the same explicit header.
                // `create_directory` sends `Some(Vec::new())` and hit this.
                builder = builder.header(reqwest::header::CONTENT_LENGTH, "0");
            }
        } else if matches!(req.method, Method::PUT | Method::POST | Method::PATCH) {
            // Azure's front end rejects a body-bearing method that arrives with
            // neither a Content-Length nor chunked encoding:
            //   HTTP 411 -- "The request must be chunked or have a content
            //   length."
            // reqwest omits Content-Length entirely when no body is set, so
            // every bodyless PUT/POST hit this: copy (Copy Blob), rename (which
            // falls back to copy), set-metadata, and the zero-byte directory
            // marker. GET/HEAD are excluded -- they need no such header, and
            // some intermediaries treat a Content-Length on them as malformed.
            //
            // This does NOT perturb the Shared Key signature: the canonical
            // string uses the empty string for a zero Content-Length (the
            // 2015-02-21-and-later rule), which is exactly what the
            // `content_length: None` above already encodes.
            builder = builder.header(reqwest::header::CONTENT_LENGTH, "0");
        }
        // The evidence below is withheld for ANY redirect — see [`note_redirected`]
        // for why azure is stricter than the gcs sibling, and why the hop is
        // observed as it happens rather than inferred from the final URL.
        //
        // Built rather than sent through the builder so the watch can wrap the
        // whole redirect chain.
        let request = builder.build().map_err(|e| {
            Error::new(
                ErrorCode::Internal,
                format!("Azure request could not be built for {}: {e}", req.url),
            )
        })?;
        let class = req.class;
        // Writes stay direct by policy, so a mutating method carrying a
        // cache-routed class is a mislabelled call site rather than a request
        // shape. Caught once here instead of trusted at every literal.
        let mutating = matches!(
            req.method,
            Method::PUT | Method::POST | Method::PATCH | Method::DELETE
        );
        debug_assert!(
            !(mutating && class.route() == Route::ContentCache),
            "azure: mutating request {} {} carries cache-routed class {class:?}",
            req.method,
            req.url
        );
        // Before anything is sent: a request that names two versions is
        // answered for neither, and a redirect could carry it to an origin
        // that answers for one of them.
        let pinned_version = pinned_version(request.url())?;
        let (outcome, unredirected) =
            watching_redirects(self.send_following_redirects(request, class, &req.url)).await;
        let (response, cache_status, answered_elsewhere) = outcome?;
        let status = response.status().as_u16();
        let mut header_map = HeaderMap::new();
        for (name, value) in response.headers() {
            if let Ok(value_str) = value.to_str() {
                header_map.insert(name.as_str(), value_str);
            }
        }
        // Record the verdict from the status and headers, BEFORE draining the
        // body. The service has already delivered its answer at this point, and
        // a body that fails mid-stream — a reset connection, a proxy closing
        // early — must not discard it. Losing a REFUSAL here is the dangerous
        // half: a multi-request operation whose first request was accepted and
        // whose second was refused with a truncated body would look like an
        // operation with an acceptance and no refusal, and promote a connection
        // whose credential had just died.
        //
        // One judgment, two scopes: a refusal condemns the credential for the
        // whole connection, while an acceptance vindicates only the operation
        // that earned it.
        //
        // Neither is recorded for an answer the content cache served from its
        // store. A HIT was filled by whoever asked first and is replayed to
        // everyone who asks next, credential or no credential; the origin never
        // saw THIS request, so the status says nothing about this connection —
        // see `content_cache::is_origin_verdict`. Promoting on one would latch
        // `Authenticated` on a credential the service never checked, and the
        // refusal half is the same trap in reverse: nginx keeps a 403 for a
        // second, so a cached refusal is someone else's.
        let error_code = header_map.first("x-ms-error-code");
        // Each arm names its own rule outright. Writing this as
        // `vetoes_promotion(..) && is_credential_rejection(..)` would mean the
        // same thing only while the second stays a subset of the first, and
        // nothing here would notice if that stopped being true.
        let refused = match refusal {
            RefusalScope::Any => vetoes_promotion(status, error_code),
            RefusalScope::CredentialOnly => is_credential_rejection(status, error_code),
        };
        if !unredirected {
            tracing::debug!(
                plugin = "azure",
                status,
                "azure: response was redirected away from the signed URL; \
                 recording no evidence in either direction"
            );
        } else if !content_cache::is_origin_verdict(&cache_status) {
            tracing::debug!(
                plugin = "azure",
                status,
                content_cache.status = %cache_status.status.as_deref().unwrap_or("none"),
                "azure: response was served by the content cache rather than the origin; \
                 recording no evidence in either direction"
            );
        } else if refused {
            self.note_refusal();
        } else if proves_credentials(status, &header_map) {
            credit_operation_acceptance();
        }
        let body = response.bytes().await.map_err(|e| {
            Error::new(
                ErrorCode::Transient,
                format!("Azure response body read failed: {e}"),
            )
        })?;
        Ok(AzureResponse {
            status,
            headers: header_map,
            body: body.to_vec(),
            answered_elsewhere,
            pinned_version,
        })
    }

    /// Send `request` and follow every redirect under the shared rule
    /// (`ovstorage_plugin::redirect_chain`): a hop to another origin carries
    /// neither `Authorization` nor any `x-ms-*` header, and a hop back to the
    /// origin the request started on carries them again.
    ///
    /// Every hop is routed for itself. A hop the shared rule sends through
    /// the content cache keeps its logical HTTPS URL until immediately before
    /// the proxy transmission. Anything else goes direct: a payload authorized
    /// by its headers (an Entra bearer, a Shared Key signature), a plain-`http`
    /// hop, and every request when no cache is configured. Every Azure payload
    /// read today is a redirect the follower fetches, so the header rule holds
    /// for a Data call site added here later.
    ///
    /// Returns the cache's account of the final hop alongside the response, so
    /// the caller can tell an answer the origin gave from one the cache served.
    /// A direct answer is the origin's by construction.
    async fn send_following_redirects(
        &self,
        mut request: reqwest::Request,
        class: RequestClass,
        original_url: &str,
    ) -> Result<(Response, CacheStatus, bool)> {
        use ovstorage_plugin::redirect_chain::{FollowOptions, RedirectChain};
        // One deadline for the chain, as when the client followed by itself:
        // its timeout bounded every hop together.
        let mut chain = RedirectChain::with_options(
            &request,
            FollowOptions {
                client_timeout: Some(REQUEST_TIMEOUT),
                ..FollowOptions::default()
            },
        );
        // What the operation asked for, which every hop is held to.
        let (first_method, first_url) = (request.method().clone(), request.url().clone());
        // Whether the request now being sent goes to another origin.
        let mut elsewhere = false;
        loop {
            let replay = request.try_clone();
            let cache_http = self
                .cache_http
                .as_ref()
                .filter(|_| content_cache::route(&request, class, false) == Route::ContentCache);
            let (response, cache_status) = if let Some(cache_http) = cache_http {
                let logical = replay.as_ref().ok_or_else(|| {
                    Error::new(
                        ErrorCode::Internal,
                        "Azure cache-routed read request body is not replayable",
                    )
                })?;
                let response = cache_http
                    .send(request, class)
                    .await?
                    .map_err(|error| request_failed(original_url, error))?;
                let cache_status = self.log_content_cache_status(&response, logical);
                (response, cache_status)
            } else {
                let response = self
                    .control_http
                    .execute(request)
                    .await
                    .map_err(|error| request_failed(original_url, error))?;
                (response, CacheStatus::default())
            };
            match chain.next(&response, replay) {
                Ok(Some(mut next)) => {
                    note_redirected();
                    // A `303`, or a `301`/`302` answered to a `POST`, turns
                    // the request into a `GET`. Followed, a `DELETE` or a
                    // `PUT` would end as a read of the same resource, and
                    // the read's `200` would be reported as the mutation
                    // having happened. No Azure operation is answered that
                    // way, so the operation fails instead.
                    //
                    // The failure is final. A server may answer `303` after
                    // it applied the request, so sending the mutation again
                    // could delete a blob written since, or add a version.
                    // The message names no URL: the physical one may carry
                    // a gateway's capability in its path.
                    if next.method() != first_method {
                        return Err(Error::new(
                            ErrorCode::Unsupported,
                            format!(
                                "Azure answered {first_method} with an HTTP {} redirect that \
                                 continues as {}, which is not the operation that was asked \
                                 for; whether the service applied the {first_method} is not \
                                 known",
                                response.status().as_u16(),
                                next.method(),
                            ),
                        ));
                    }
                    // A SAS is the one credential that travels in the URL,
                    // so the chain's header rule does not carry it. A hop
                    // the chain credentials (one on the origin the request
                    // started on) gets it back; any other hop is sent the
                    // `Location` as written. It goes back before the hop is
                    // judged below, so that what is judged is the URL that
                    // goes on the wire: a SAS may itself name the version.
                    let credentialed = chain.hop_is_credentialed();
                    if credentialed && let AuthSource::Sas { sas_token } = self.auth.source() {
                        reapply_sas(next.url_mut(), sas_token);
                    }
                    // A request pinned to a version names that version and
                    // no other. A hop on the account's origin that drops or
                    // changes the pin names the current blob, or another
                    // version, and its answer would be reported under the
                    // pin the caller gave: a `stat` of version A returning
                    // the current blob's properties. Sending such a hop
                    // without a credential is not enough, because a public
                    // container answers it all the same, so the operation
                    // fails, for good: the same redirect would answer a
                    // retry. Another origin's query is its own and is not
                    // judged.
                    if ovstorage_plugin::redirect_chain::same_origin(&first_url, next.url())
                        && !keeps_version_pin(&first_url, next.url())
                    {
                        return Err(Error::new(
                            ErrorCode::Unsupported,
                            format!(
                                "Azure answered a request pinned to a version with an HTTP {} \
                                 redirect to a URL that does not name that version",
                                response.status().as_u16(),
                            ),
                        ));
                    }
                    // A Shared Key signature does travel in a header, so the
                    // chain returns it, but it is an HMAC over the method,
                    // path and query of the request it was computed for. A
                    // hop the chain credentials names a different resource,
                    // so it is signed again for what it actually sends.
                    if credentialed
                        && let AuthSource::SharedKey { account_key_bytes } = self.auth.source()
                    {
                        // The account key can sign anything on the account,
                        // so the hop is signed only while it is still the
                        // operation that was asked for. Otherwise it goes
                        // out as a hop to another origin does, with no
                        // credential.
                        if self.shared_key_hop_in_scope(&first_url, &next) {
                            self.sign_shared_key_hop(&mut next, account_key_bytes)?;
                        } else {
                            ovstorage_plugin::redirect_chain::retain_cross_origin_headers(
                                next.headers_mut(),
                            );
                        }
                    }
                    elsewhere =
                        !ovstorage_plugin::redirect_chain::same_origin(&first_url, next.url());
                    request = next;
                }
                Ok(None) => return Ok((response, cache_status, elsewhere)),
                // Fails rather than handing the caller an unfollowed `3xx`.
                Err(error) => {
                    return Err(Error::new(
                        ErrorCode::Transient,
                        format!("Azure request failed for {original_url}: {error}"),
                    ));
                }
            }
        }
    }

    /// Whether a redirect hop on the account's origin is still the operation
    /// the first request asked for, so that the account key may sign it. The
    /// hop has the first request's method: a redirect that changes it ends
    /// the operation.
    ///
    /// A hop that names exactly the first request's path and query is. A
    /// request that changes something (anything but `GET` and `HEAD`) must:
    /// a hop to another blob names a different thing to delete. A hop that
    /// drops or changes a version pin never gets here, for a read or a
    /// mutation: it ends the operation ([`keeps_version_pin`]). A read may
    /// also move inside the container it started
    /// in, which is one of the connection's own
    /// ([`Self::with_shared_key_scopes`]): the endpoint's path and the
    /// container, matched on whole path segments. The container is never
    /// guessed from the path, because an endpoint may carry a path of its
    /// own (`https://host/gateway/{container}`) and a container may be named
    /// as its account is.
    fn shared_key_hop_in_scope(&self, first_url: &reqwest::Url, hop: &reqwest::Request) -> bool {
        use ovstorage_plugin::redirect_chain::same_origin;
        if hop.url().path() == first_url.path() && hop.url().query() == first_url.query() {
            return true;
        }
        if !matches!(*hop.method(), Method::GET | Method::HEAD) {
            return false;
        }
        let within = |path: &str, scope: &str| {
            let scope = scope.trim_end_matches('/');
            path.strip_prefix(scope)
                .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        };
        self.shared_key_scopes.iter().any(|scope| {
            same_origin(scope, first_url)
                && within(first_url.path(), scope.path())
                && within(hop.url().path(), scope.path())
        })
    }

    /// Replace a hop's `Authorization` with a Shared Key signature computed
    /// from the hop itself: its method, the path and query of its URL, the
    /// `x-ms-*` and conditional headers it carries and the length of its
    /// body. The canonical path is the request URL's path byte for byte, as
    /// it is for the first request.
    fn sign_shared_key_hop(
        &self,
        request: &mut reqwest::Request,
        account_key_bytes: &[u8],
    ) -> Result<()> {
        let header = |name: &str| {
            request
                .headers()
                .get(name)
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned)
        };
        let ms_headers: Vec<(String, String)> = request
            .headers()
            .iter()
            .filter(|(name, _)| name.as_str().starts_with("x-ms-"))
            .filter_map(|(name, value)| {
                value
                    .to_str()
                    .ok()
                    .map(|value| (name.as_str().to_string(), value.to_string()))
            })
            .collect();
        let canonical_query: Vec<(String, String)> = request
            .url()
            .query_pairs()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
            .collect();
        let body_len = request
            .body()
            .and_then(|body| body.as_bytes())
            .map_or(0, |body| body.len() as u64);
        let (content_type, content_md5) = (header("content-type"), header("content-md5"));
        let (if_match, if_none_match) = (header("if-match"), header("if-none-match"));
        let range = header("range");
        let canonical = shared_key_string_to_sign(&SharedKeyRequest {
            method: request.method().as_str(),
            account: &self.account,
            canonical_path: request.url().path(),
            canonical_query: &canonical_query,
            headers: &ms_headers,
            content_length: (body_len != 0).then_some(body_len),
            content_type: content_type.as_deref(),
            content_md5: content_md5.as_deref(),
            if_match: if_match.as_deref(),
            if_none_match: if_none_match.as_deref(),
            range: range.as_deref(),
        });
        let signature = shared_key_signature(account_key_bytes, &canonical)?;
        let value =
            HeaderValue::from_str(&shared_key_authorization_value(&self.account, &signature))
                .map_err(|error| {
                    Error::new(
                        ErrorCode::Internal,
                        format!("Azure Shared Key signature is not a header value: {error}"),
                    )
                })?;
        request
            .headers_mut()
            .insert(reqwest::header::AUTHORIZATION, value);
        Ok(())
    }

    /// Record which cache served a cache-routed response, and hand the
    /// extracted status back so the evidence rule reads the same headers the
    /// operator sees logged. `request` is the logical request for this hop,
    /// its URL still `https` and still carrying any SAS token, so the event
    /// names the origin through [`RedactedUrl`] and never the transmit form.
    fn log_content_cache_status(
        &self,
        response: &Response,
        request: &reqwest::Request,
    ) -> CacheStatus {
        let cache_status =
            CacheStatus::from_headers(response.headers().iter().filter_map(|(name, value)| {
                value.to_str().ok().map(|value| (name.as_str(), value))
            }));
        tracing::debug!(
            plugin = "azure",
            content_cache.status = %cache_status.status_or_none(),
            content_cache.via = %cache_status.via_or_none(),
            content_cache.age = %cache_status.age_or_none(),
            http.method = %request.method(),
            http.version = ?response.version(),
            url = %RedactedUrl(request.url()),
            "azure: content-cache response"
        );
        cache_status.record_metric_for(route_label::AZURE);
        cache_status
    }
}

/// The one version `url` names, if it names any: the value every version
/// selector on it ([`crate::backend::PINNED_VERSION_KEYS`]) agrees on. A
/// URL may carry the selector twice with one value, from the address and
/// from a SAS.
///
/// # Errors
///
/// `InvalidArgument` when the selectors disagree, wherever they came from:
/// the address and the connection's SAS, or the SAS alone. The message
/// names no value, since any of them may be part of the SAS.
fn pinned_version(url: &reqwest::Url) -> Result<Option<String>> {
    let mut values = url
        .query_pairs()
        .filter(|(name, _)| {
            crate::backend::PINNED_VERSION_KEYS
                .iter()
                .any(|key| name.eq_ignore_ascii_case(key))
        })
        .map(|(_, value)| value.into_owned());
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.all(|value| value == first) {
        Ok(Some(first))
    } else {
        Err(Error::new(
            ErrorCode::InvalidArgument,
            "Azure request contains conflicting `versionid` values, so it names no one version",
        ))
    }
}

/// Whether `hop` names the version `first` is pinned to. For every version
/// selector `first` carries ([`crate::backend::PINNED_VERSION_KEYS`]), `hop`
/// either carries it exactly as `first` did, or names the one version
/// `first` named exactly once. A request that pins nothing is kept by any
/// hop.
///
/// `first` may carry the selector twice with one value: an address pinned
/// to a version on a connection whose SAS names that version too. A hop
/// that names the version once is that same version ([`reapply_sas`] leaves
/// the SAS's copy out where the `Location` wrote it). A hop with another
/// value, with none, or with the selector repeated in any other way is not.
fn keeps_version_pin(first: &reqwest::Url, hop: &reqwest::Url) -> bool {
    let values = |url: &reqwest::Url, key: &str| -> Vec<String> {
        url.query_pairs()
            .filter(|(name, _)| name.eq_ignore_ascii_case(key))
            .map(|(_, value)| value.into_owned())
            .collect()
    };
    crate::backend::PINNED_VERSION_KEYS.iter().all(|key| {
        let pinned = values(first, key);
        if pinned.is_empty() {
            return true;
        }
        let named = values(hop, key);
        named == pinned
            || matches!(named.as_slice(), [once] if pinned.iter().all(|value| value == once))
    })
}

/// Append the connection's SAS to a redirect hop on the account's origin,
/// keeping the query the `Location` named. A hop that already carries a
/// signature (`sig`) is left as written: it is either the server's own grant
/// for the URL it named or this SAS echoed back, and a second set of grant
/// parameters would make the request ambiguous.
///
/// A SAS may itself name a version ([`crate::backend::PINNED_VERSION_KEYS`]),
/// and a `Location` may repeat that selector while leaving the rest of the
/// SAS out. Where the `Location` names the selector exactly once, with the
/// SAS's own value, the SAS's copy is left out, so the hop names the version
/// once. Any other combination (another value, or the selector repeated) is
/// appended as it is and left for [`keeps_version_pin`] to refuse.
fn reapply_sas(hop: &mut reqwest::Url, sas_token: &str) {
    if hop.query_pairs().any(|(name, _)| name == "sig") {
        return;
    }
    // One segment of the SAS, decoded as the hop's own query is.
    let decoded = |segment: &str| {
        url::form_urlencoded::parse(segment.as_bytes())
            .next()
            .map(|(name, value)| (name.into_owned(), value.into_owned()))
    };
    let already_named = |segment: &str| {
        let Some((name, value)) = decoded(segment) else {
            return false;
        };
        if !crate::backend::PINNED_VERSION_KEYS
            .iter()
            .any(|key| name.eq_ignore_ascii_case(key))
        {
            return false;
        }
        let mut named = hop
            .query_pairs()
            .filter(|(hop_name, _)| hop_name.eq_ignore_ascii_case(&name));
        matches!((named.next(), named.next()), (Some((_, hop_value)), None) if hop_value == value)
    };
    // The SAS's own segments, byte for byte: its signature covers them.
    let sas: Vec<&str> = sas_token
        .split('&')
        .filter(|segment| !segment.is_empty() && !already_named(segment))
        .collect();
    let query = match hop.query() {
        Some(query) if !query.is_empty() => format!("{query}&{}", sas.join("&")),
        _ => sas.join("&"),
    };
    hop.set_query(Some(&query));
}

/// The `Transient` error for a request that produced no response at all.
///
/// `reqwest::Error`'s `Display` names only the phase — "error sending request"
/// — and keeps the cause in `source()`. The cause is the part an operator
/// needs here: this client holds two connection pools that trust different
/// certificates, and "connection refused", "invalid peer certificate" and a
/// reset mid-handshake each point at a different hop. So the chain is
/// flattened into the message. The URL reqwest attaches is dropped in favour
/// of `url`, the logical origin URL before any SAS token was appended, so the
/// message names the resource without carrying a credential.
fn request_failed(url: &str, error: reqwest::Error) -> Error {
    let detail =
        ovstorage_plugin::content_cache::reqwest::describe_transport_error(&error.without_url());
    Error::new(
        ErrorCode::Transient,
        format!("Azure request failed for {url}: {detail}"),
    )
}

fn to_reqwest_headers(headers: &[(String, String)]) -> Result<ReqHeaderMap> {
    let mut map = ReqHeaderMap::new();
    for (name, value) in headers {
        let header_name = HeaderName::from_bytes(name.as_bytes()).map_err(|e| {
            Error::new(
                ErrorCode::Internal,
                format!("invalid header name '{name}': {e}"),
            )
        })?;
        let header_value = HeaderValue::from_str(value).map_err(|e| {
            Error::new(
                ErrorCode::Internal,
                format!("invalid header value for '{name}': {e}"),
            )
        })?;
        map.append(header_name, header_value);
    }
    Ok(map)
}

/// Translate a non-2xx Azure response into the typed error code best matching the HTTP status.
///
/// 401 → `AuthRequired`, the code the connection lifecycle treats as an auth failure rather
/// than a data error. `default_classify` reads it as `NeedsInteractive`, so the host routes the
/// caller to re-auth rather than silently retrying. 403 → `PermissionDenied` (final): the
/// principal is authenticated but the RBAC role on the container/blob lacks the operation.
///
/// The provider response body is dropped by design: an `AuthenticationFailed` body echoes the
/// request MAC and the canonical string-to-sign, so only the allowlisted provider error code
/// from [`crate::error_body::provider_detail`] and the `x-ms-request-id` correlation GUID reach
/// the message. The headers go in alongside the body because `stat` issues a HEAD, whose
/// response has no body at all — there the `x-ms-error-code` header is the only place the
/// provider code exists.
pub(crate) fn map_status_to_error(response: &AzureResponse, operation: &str) -> Error {
    let status = response.status;
    let detail = crate::error_body::provider_detail(&response.body, &response.headers);
    let request = crate::error_body::request_id(&response.headers)
        .map(|id| format!("; request_id={id}"))
        .unwrap_or_default();
    if status == 401 {
        return Error::new(
            ErrorCode::AuthRequired,
            format!("Azure {operation} requires authentication (HTTP 401; {detail}{request})"),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("azure_unauthorized".into()),
            expired_at: None,
        });
    }
    let code = match status {
        403 => ErrorCode::PermissionDenied,
        404 | 410 => ErrorCode::NotFound,
        409 => ErrorCode::AlreadyExists,
        412 => ErrorCode::PreconditionFailed,
        416 => ErrorCode::InvalidArgument,
        // match-arm order matters: 408/504 + 429/503 must precede the 500..=599 catchall.
        408 | 504 => ErrorCode::DeadlineExceeded,
        429 | 503 => ErrorCode::ResourceExhausted,
        500..=599 => ErrorCode::Transient,
        status => ovstorage_plugin::http_status_error_code(status),
    };
    Error::new(
        code,
        format!("Azure {operation} returned HTTP {status} ({detail}{request})"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_plugin::content_cache::CONNECT_TIMEOUT;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// What azure answers a `SharedKey` signature that does not cover the
    /// resource the request landed on.
    const REWRITTEN_REFUSAL: &str = "HTTP/1.1 403 Forbidden\r\n\
         x-ms-error-code: AuthenticationFailed\r\n\
         x-ms-request-id: req-1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

    fn response_with_status(status: u16, body: &[u8]) -> AzureResponse {
        AzureResponse {
            status,
            headers: HeaderMap::default(),
            body: body.to_vec(),
            answered_elsewhere: false,
            pinned_version: None,
        }
    }

    fn shared_key_client() -> (AzureClient, Vec<u8>) {
        use base64::Engine as _;
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};

        let account_key_bytes = b"0123456789abcdef".to_vec();
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "account_key".into(),
            SecretValue::Bytes(SecretBytes(
                base64::engine::general_purpose::STANDARD
                    .encode(&account_key_bytes)
                    .into_bytes(),
            )),
        );
        let auth = AzureAuth::resolve(&bundle).expect("shared key auth resolves");
        (
            AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
                .expect("client builds"),
            account_key_bytes,
        )
    }

    async fn raw_request_listener() -> (String, tokio::task::JoinHandle<String>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind raw request listener");
        let url = format!("http://{}", listener.local_addr().unwrap());
        let captured = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.expect("accept request");
            let mut raw = Vec::new();
            let mut buf = [0u8; 4096];
            loop {
                let count = stream.read(&mut buf).await.expect("read request head");
                if count == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..count]);
                if raw.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            stream
                .write_all(
                    b"HTTP/1.1 200 OK\r\nx-ms-request-id: req-raw-wire\r\n\
                      content-length: 0\r\nconnection: close\r\n\r\n",
                )
                .await
                .expect("write response");
            stream.shutdown().await.expect("shutdown response");
            String::from_utf8(raw).expect("request head is ASCII")
        });
        (url, captured)
    }

    fn raw_header_values<'a>(request: &'a str, wanted: &str) -> Vec<&'a str> {
        request
            .split("\r\n")
            .filter_map(|line| line.split_once(':'))
            .filter(|(name, _)| name.eq_ignore_ascii_case(wanted))
            .map(|(_, value)| value.trim())
            .collect()
    }

    #[tokio::test]
    async fn shared_key_if_match_is_quoted_once_and_signed_as_sent() {
        for supplied in ["etag-value", "\"etag-value\""] {
            let (url, captured) = raw_request_listener().await;
            let (client, account_key_bytes) = shared_key_client();
            let canonical_path = "/acct/bkt/obj.txt";
            client
                .send(AzureRequest {
                    method: Method::PUT,
                    class: RequestClass::Write,
                    url: format!("{url}/bkt/obj.txt"),
                    canonical_path,
                    canonical_query: vec![],
                    extra_headers: vec![],
                    content_type: None,
                    content_md5: None,
                    if_match: Some(supplied.into()),
                    if_none_match: None,
                    range: None,
                    body: None,
                })
                .await
                .expect("capturing endpoint accepts request");
            let request = captured.await.expect("capture task completes");

            let if_match = raw_header_values(&request, "if-match");
            assert_eq!(if_match, ["\"etag-value\""], "{request}");

            let date = raw_header_values(&request, X_MS_DATE);
            let version = raw_header_values(&request, X_MS_VERSION);
            assert_eq!(date.len(), 1, "{request}");
            assert_eq!(version.len(), 1, "{request}");
            let signed_headers = vec![
                (X_MS_VERSION.to_string(), version[0].to_string()),
                (X_MS_DATE.to_string(), date[0].to_string()),
            ];
            let signing_request = SharedKeyRequest {
                method: "PUT",
                account: "acct",
                canonical_path,
                canonical_query: &[],
                headers: &signed_headers,
                content_length: None,
                content_type: None,
                content_md5: None,
                if_match: Some(if_match[0]),
                if_none_match: None,
                range: None,
            };
            let canonical = shared_key_string_to_sign(&signing_request);
            let signature = shared_key_signature(&account_key_bytes, &canonical).unwrap();
            let expected = shared_key_authorization_value("acct", &signature);
            assert_eq!(
                raw_header_values(&request, "authorization"),
                [expected.as_str()],
                "wire authorization must sign the wire If-Match value"
            );
        }
    }

    #[tokio::test]
    async fn shared_key_if_none_match_preserves_wildcard_quotes_etags_and_signs_as_sent() {
        for (supplied, expected_wire) in [
            ("*", "*"),
            ("etag-value", "\"etag-value\""),
            ("\"etag-value\"", "\"etag-value\""),
        ] {
            let (url, captured) = raw_request_listener().await;
            let (client, account_key_bytes) = shared_key_client();
            let canonical_path = "/acct/bkt/obj.txt";
            client
                .send(AzureRequest {
                    method: Method::PUT,
                    class: RequestClass::Write,
                    url: format!("{url}/bkt/obj.txt"),
                    canonical_path,
                    canonical_query: vec![],
                    extra_headers: vec![],
                    content_type: None,
                    content_md5: None,
                    if_match: None,
                    if_none_match: Some(supplied.into()),
                    range: None,
                    body: None,
                })
                .await
                .expect("capturing endpoint accepts request");
            let request = captured.await.expect("capture task completes");

            let if_none_match = raw_header_values(&request, "if-none-match");
            assert_eq!(if_none_match, [expected_wire], "{request}");

            let date = raw_header_values(&request, X_MS_DATE);
            let version = raw_header_values(&request, X_MS_VERSION);
            assert_eq!(date.len(), 1, "{request}");
            assert_eq!(version.len(), 1, "{request}");
            let signed_headers = vec![
                (X_MS_VERSION.to_string(), version[0].to_string()),
                (X_MS_DATE.to_string(), date[0].to_string()),
            ];
            let signing_request = SharedKeyRequest {
                method: "PUT",
                account: "acct",
                canonical_path,
                canonical_query: &[],
                headers: &signed_headers,
                content_length: None,
                content_type: None,
                content_md5: None,
                if_match: None,
                if_none_match: Some(if_none_match[0]),
                range: None,
            };
            let canonical = shared_key_string_to_sign(&signing_request);
            let signature = shared_key_signature(&account_key_bytes, &canonical).unwrap();
            let expected = shared_key_authorization_value("acct", &signature);
            assert_eq!(
                raw_header_values(&request, "authorization"),
                [expected.as_str()],
                "wire authorization must sign the exact wire If-None-Match value"
            );
        }
    }

    #[tokio::test]
    async fn bodyless_put_sends_exact_zero_content_length() {
        let (url, captured) = raw_request_listener().await;
        let (client, _) = shared_key_client();
        let canonical_path = "/acct/bkt/copied.bin";

        client
            .send(AzureRequest {
                method: Method::PUT,
                class: RequestClass::Write,
                url: format!("{url}/bkt/copied.bin"),
                canonical_path,
                canonical_query: vec![],
                extra_headers: vec![("x-ms-copy-source".into(), "source".into())],
                content_type: None,
                content_md5: None,
                if_match: None,
                if_none_match: None,
                range: None,
                body: None,
            })
            .await
            .expect("capturing endpoint accepts request");
        let request = captured.await.expect("capture task completes");

        assert_eq!(raw_header_values(&request, "content-length"), ["0"]);
        assert!(
            raw_header_values(&request, "transfer-encoding").is_empty(),
            "bodyless PUT must not become chunked: {request}"
        );
    }

    /// Shape of a real Shared Key 401: the `<AuthenticationErrorDetail>`
    /// element echoes the request MAC and the whole canonical string-to-sign.
    const SIGNATURE_MAC: &str = "8fN2q1vZk3pQ0rT7yXbL5cJmA9sWdE4uH6gK1nR8oI=";
    fn authentication_failed_body() -> Vec<u8> {
        format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\
             <Error><Code>AuthenticationFailed</Code>\
             <Message>Server failed to authenticate the request. Make sure the value of \
             Authorization header is formed correctly including the signature.</Message>\
             <AuthenticationErrorDetail>The MAC signature found in the HTTP request \
             '{SIGNATURE_MAC}' is not the same as any computed signature. Server used \
             following string to sign: 'GET\n\n\n\n\n\n\n\n\n\n\n\n\
             x-ms-date:Mon, 01 Jun 2026 00:00:00 GMT\nx-ms-version:2023-11-03\n\
             /acct123/assets/secret.bin'. SharedKey acct123:{SIGNATURE_MAC}\
             </AuthenticationErrorDetail></Error>"
        )
        .into_bytes()
    }

    /// The reported defect: a 401 body carries credential-derived material, so
    /// nothing but the allowlisted `<Code>` token may reach `message()`.
    #[test]
    fn map_status_to_error_401_suppresses_signature_bearing_body() {
        let response = response_with_status(401, &authentication_failed_body());
        let err = map_status_to_error(&response, "GetBlob");
        let message = err.message();
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        assert!(
            message.contains("AuthenticationFailed"),
            "provider code should survive: {message}"
        );
        assert!(!message.contains(SIGNATURE_MAC), "MAC leaked: {message}");
        assert!(!message.contains("string to sign"), "S2S leaked: {message}");
        assert!(!message.contains("StringToSign"), "S2S leaked: {message}");
        assert!(
            !message.contains("SharedKey acct123:"),
            "Authorization literal leaked: {message}"
        );
        assert!(
            !message.contains("x-ms-date"),
            "canonical headers leaked: {message}"
        );
    }

    /// The same suppression applies on the generic (non-401) arm.
    #[test]
    fn map_status_to_error_generic_arm_suppresses_body() {
        let response = response_with_status(403, &authentication_failed_body());
        let err = map_status_to_error(&response, "PutBlob");
        let message = err.message();
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(message.contains("Azure PutBlob returned HTTP 403"));
        assert!(message.contains("code=AuthenticationFailed"));
        assert!(!message.contains(SIGNATURE_MAC), "MAC leaked: {message}");
    }

    /// Byte 512 of this body lands inside a multi-byte UTF-8 sequence. The
    /// sanitizer bounds its scan by byte but never slices a `&str`, so a
    /// mid-sequence boundary is not a panic site.
    #[test]
    fn map_status_to_error_does_not_panic_on_multi_byte_boundary() {
        // 'é' is two bytes; a leading odd-length ASCII run puts the 512th byte
        // in the middle of one of them. '🔒' is four bytes, straddling it too.
        let mut body = String::from("x");
        body.push_str(&"é".repeat(400));
        body.push_str(&"🔒".repeat(64));
        assert!(body.len() > 512);
        assert!(!body.is_char_boundary(512));
        let response = response_with_status(500, body.as_bytes());
        let err = map_status_to_error(&response, "GetBlob");
        assert_eq!(err.code(), ErrorCode::Transient);
        assert!(err.message().contains("no provider error code"));
        assert!(!err.message().contains('é'));
    }

    /// Invalid UTF-8 is likewise summarized, never quoted.
    #[test]
    fn map_status_to_error_handles_non_utf8_body() {
        let response = response_with_status(500, &[0xff, 0xfe, 0x00, 0x80]);
        let err = map_status_to_error(&response, "GetBlob");
        assert_eq!(err.code(), ErrorCode::Transient);
        assert!(
            err.message()
                .contains("no provider error code; 4 byte body suppressed")
        );
    }

    /// `x-ms-request-id` is server-generated, not credential-derived: it is the
    /// correlation handle that replaces the body for operators.
    #[test]
    fn map_status_to_error_surfaces_request_id_header() {
        let response = AzureResponse {
            status: 404,
            headers: HeaderMap::from_pairs([
                ("x-ms-request-id", "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed"),
                ("x-ms-version", "2023-11-03"),
            ]),
            body: b"<Error><Code>BlobNotFound</Code></Error>".to_vec(),
            answered_elsewhere: false,
            pinned_version: None,
        };
        let err = map_status_to_error(&response, "GetBlob");
        assert_eq!(err.code(), ErrorCode::NotFound);
        assert_eq!(
            err.message(),
            "Azure GetBlob returned HTTP 404 (code=BlobNotFound; \
             request_id=1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed)"
        );
    }

    /// With no correlation header the message carries the detail alone — no
    /// dangling separator.
    #[test]
    fn map_status_to_error_omits_request_id_when_absent() {
        let response = response_with_status(409, b"<Error><Code>BlobAlreadyExists</Code></Error>");
        let err = map_status_to_error(&response, "PutBlob");
        assert_eq!(err.code(), ErrorCode::AlreadyExists);
        assert_eq!(
            err.message(),
            "Azure PutBlob returned HTTP 409 (code=BlobAlreadyExists)"
        );
    }

    #[test]
    fn map_status_to_error_401_is_auth_required_with_context() {
        let response = response_with_status(401, b"<Error>InvalidAuthenticationInfo</Error>");
        let err = map_status_to_error(&response, "GetBlob");
        assert_eq!(err.code(), ErrorCode::AuthRequired);
        match err.context() {
            Some(ErrorContext::Auth {
                reason, expired_at, ..
            }) => {
                assert_eq!(reason.as_deref(), Some("azure_unauthorized"));
                assert!(expired_at.is_none());
            }
            other => panic!("expected Auth context, got {other:?}"),
        }
    }

    #[test]
    fn map_status_to_error_403_is_permission_denied_no_context() {
        let response = response_with_status(403, b"<Error>AuthorizationFailure</Error>");
        let err = map_status_to_error(&response, "GetBlob");
        assert_eq!(err.code(), ErrorCode::PermissionDenied);
        assert!(err.context().is_none());
    }

    #[test]
    fn map_status_to_error_404_410_are_not_found() {
        let r404 = response_with_status(404, b"<Error>BlobNotFound</Error>");
        assert_eq!(
            map_status_to_error(&r404, "GetBlob").code(),
            ErrorCode::NotFound
        );
        let r410 = response_with_status(410, b"");
        assert_eq!(
            map_status_to_error(&r410, "GetBlob").code(),
            ErrorCode::NotFound
        );
    }

    #[test]
    fn map_status_to_error_412_is_precondition_failed() {
        let r = response_with_status(412, b"<Error>ConditionNotMet</Error>");
        assert_eq!(
            map_status_to_error(&r, "GetBlob").code(),
            ErrorCode::PreconditionFailed
        );
    }

    #[test]
    fn map_status_to_error_416_is_invalid_argument() {
        let r = response_with_status(416, b"<Error>InvalidRange</Error>");
        assert_eq!(
            map_status_to_error(&r, "GetBlob").code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn map_status_to_error_408_504_are_deadline_exceeded() {
        let r408 = response_with_status(408, b"");
        assert_eq!(
            map_status_to_error(&r408, "GetBlob").code(),
            ErrorCode::DeadlineExceeded
        );
        let r504 = response_with_status(504, b"");
        assert_eq!(
            map_status_to_error(&r504, "GetBlob").code(),
            ErrorCode::DeadlineExceeded
        );
    }

    #[test]
    fn map_status_to_error_429_503_are_resource_exhausted() {
        let r429 = response_with_status(429, b"<Error>ServerBusy</Error>");
        assert_eq!(
            map_status_to_error(&r429, "GetBlob").code(),
            ErrorCode::ResourceExhausted
        );
        let r503 = response_with_status(503, b"<Error>ServerBusy</Error>");
        assert_eq!(
            map_status_to_error(&r503, "GetBlob").code(),
            ErrorCode::ResourceExhausted
        );
    }

    #[test]
    fn map_status_to_error_500_502_are_transient() {
        let r500 = response_with_status(500, b"");
        assert_eq!(
            map_status_to_error(&r500, "GetBlob").code(),
            ErrorCode::Transient
        );
        let r502 = response_with_status(502, b"");
        assert_eq!(
            map_status_to_error(&r502, "GetBlob").code(),
            ErrorCode::Transient
        );
    }

    /// Unknown 5xx surfaces as Transient (library will retry).
    #[test]
    fn map_status_to_error_unknown_5xx_is_transient() {
        let r = response_with_status(599, b"");
        assert_eq!(
            map_status_to_error(&r, "GetBlob").code(),
            ErrorCode::Transient
        );
    }

    /// Unknown 4xx refusals are non-retryable; non-4xx status gaps stay transient.
    #[test]
    fn map_status_to_error_unknown_4xx_is_invalid_argument() {
        let r = response_with_status(418, b"");
        assert_eq!(
            map_status_to_error(&r, "GetBlob").code(),
            ErrorCode::InvalidArgument
        );
        let r = response_with_status(302, b"");
        assert_eq!(
            map_status_to_error(&r, "GetBlob").code(),
            ErrorCode::Transient
        );
    }

    /// The credential-rejection judgment is status-INDEPENDENT except for a
    /// bare 401: Azure answers a refused signature with 403, but a gateway or
    /// the emulator can carry the same `x-ms-error-code` on another status, and
    /// counting that as acceptance would promote a connection whose credential
    /// had just been refused.
    #[test]
    fn credential_rejection_follows_the_error_code_whatever_the_status() {
        for status in [400, 403, 409, 500] {
            assert!(
                is_credential_rejection(status, Some("AuthenticationFailed")),
                "{status} AuthenticationFailed is a refusal"
            );
            assert!(is_credential_rejection(
                status,
                Some("InvalidAuthenticationInfo")
            ));
        }
        assert!(
            is_credential_rejection(401, None),
            "a bare 401 is a refusal"
        );
        // An accepted credential that is merely scoped, and a plain success.
        assert!(!is_credential_rejection(
            403,
            Some("AuthorizationPermissionMismatch")
        ));
        assert!(!is_credential_rejection(403, None));
        assert!(!is_credential_rejection(200, None));
        assert!(!is_credential_rejection(404, Some("BlobNotFound")));
    }

    /// A response carrying `x-ms-request-id` — every Azure Storage and Azurite
    /// response does — with a status only an authenticated request can be
    /// answered with.
    fn azure(status: u16, extra: &[(&str, &str)]) -> bool {
        let mut headers = HeaderMap::new();
        headers.insert("x-ms-request-id", "5e4d6c0e-201e-0042-3a1f-1f0b7c000000");
        for (name, value) in extra {
            headers.insert(name, value);
        }
        proves_credentials(status, &headers)
    }

    /// Acceptance is an allowlist, not "everything that is not a rejection".
    /// A throttle or an outage is not evidence about a credential, and
    /// promoting on one would authenticate a connection that proved nothing.
    #[test]
    fn only_authenticated_answers_prove_credentials() {
        for status in [200, 201, 204, 206, 409, 412, 416] {
            assert!(azure(status, &[]), "{status} is an answer");
        }
        assert!(
            !azure(404, &[]),
            "a 404 is answered for a missing container without the credential \
             deciding anything, so it proves nothing"
        );
        assert!(
            !azure(
                403,
                &[("x-ms-error-code", "AuthorizationPermissionMismatch")]
            ),
            "a 403 is not proof: the same status carries failed-signature shapes"
        );
        assert!(!azure(403, &[]), "a 403 stripped of its code is not proof");
        assert!(
            !azure(403, &[("x-ms-error-code", "AuthorizationFailure")]),
            "Azurite reports a failed signature this way"
        );
        for status in [400, 405, 411, 413, 429, 500, 503, 504] {
            assert!(
                !azure(status, &[]),
                "{status} can be raised without authenticating"
            );
        }
        for status in [400, 401, 403] {
            assert!(
                !azure(status, &[("x-ms-error-code", "AuthenticationFailed")]),
                "{status} AuthenticationFailed is a refusal"
            );
        }
        // No 3xx is an answer about a credential.
        for status in [300, 302, 304, 305, 307] {
            assert!(!azure(status, &[]), "{status} is not an answer");
        }
    }

    /// A hop back onto the account's origin gets the connection's SAS after
    /// whatever query its `Location` named, and a hop that already carries a
    /// signature is left as the server wrote it.
    #[test]
    fn a_sas_is_reapplied_once_and_never_beside_another_signature() {
        const SAS: &str = "sv=2022-11-02&sr=c&sp=r&se=2030-01-01T00%3A00%3A00Z&sig=abc%2Bdef";
        for (location, expected) in [
            (
                "https://acct.blob.core.windows.net/bkt/obj.txt",
                format!("https://acct.blob.core.windows.net/bkt/obj.txt?{SAS}"),
            ),
            (
                "https://acct.blob.core.windows.net/bkt/obj.txt?versionid=7",
                format!("https://acct.blob.core.windows.net/bkt/obj.txt?versionid=7&{SAS}"),
            ),
            // The server's own grant, or this SAS echoed back.
            (
                "https://acct.blob.core.windows.net/bkt/obj.txt?sv=2020&sig=server",
                "https://acct.blob.core.windows.net/bkt/obj.txt?sv=2020&sig=server".to_string(),
            ),
        ] {
            let mut url = reqwest::Url::parse(location).unwrap();
            reapply_sas(&mut url, SAS);
            assert_eq!(url.as_str(), expected, "{location}");
        }
    }

    /// A Shared Key client for `home`, whose connection addresses the
    /// container at `scope` (the endpoint's path and the container).
    fn scoped_shared_key_client(home: &str, scope: &str) -> AzureClient {
        use base64::Engine as _;
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};

        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "account_key".into(),
            SecretValue::Bytes(SecretBytes(
                base64::engine::general_purpose::STANDARD
                    .encode(b"0123456789abcdef")
                    .into_bytes(),
            )),
        );
        let auth = AzureAuth::resolve(&bundle).expect("shared key auth resolves");
        AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
            .expect("client builds")
            .with_shared_key_scopes([format!("{home}{scope}")])
            .expect("the scope parses")
    }

    /// `method` on `first` (a path and optional `name=value` query) at
    /// `endpoint`, as a request builder writes it.
    fn request_for<'a>(
        method: &Method,
        endpoint: &str,
        first: &str,
        canonical_path: &'a str,
    ) -> AzureRequest<'a> {
        let query = first.split_once('?').map_or("", |(_, query)| query);
        AzureRequest {
            method: method.clone(),
            class: if matches!(*method, Method::GET | Method::HEAD) {
                RequestClass::Metadata
            } else {
                RequestClass::Write
            },
            url: format!("{endpoint}{first}"),
            canonical_path,
            canonical_query: query
                .split_once('=')
                .map(|(name, value)| vec![(name.to_string(), value.to_string())])
                .unwrap_or_default(),
            extra_headers: vec![],
            content_type: None,
            content_md5: None,
            if_match: None,
            if_none_match: None,
            range: None,
            body: None,
        }
    }

    /// The account key can sign any request on the account, so a redirected
    /// hop is signed only while it is still the operation that was asked for:
    /// a mutation at exactly the same path and query, a read in the same
    /// container. Any other hop on the account's origin is sent without the
    /// signature or the `x-ms-*` headers.
    ///
    /// The container is the connection's own, endpoint path included, and
    /// is matched on whole segments: an endpoint under `/gateway` does not
    /// make `gateway` the container, and a container named as the account is
    /// does not make the blob's first segment part of it.
    #[tokio::test]
    async fn a_shared_key_hop_is_signed_only_for_the_operation_that_was_asked_for() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        const VERSION: &str = "2024-01-01T00:00:00.0000000Z";
        let pinned = format!("/bkt/obj.txt?versionid={VERSION}");
        let pinned_moved = format!("/bkt/moved.txt?versionid={VERSION}");
        for (scope, method, first, location, signed) in [
            // A pinned request stays pinned, and may move with its pin.
            (
                "/bkt",
                Method::DELETE,
                pinned.as_str(),
                pinned.as_str(),
                true,
            ),
            (
                "/bkt",
                Method::HEAD,
                pinned.as_str(),
                pinned_moved.as_str(),
                true,
            ),
            (
                "/bkt",
                Method::DELETE,
                "/bkt/obj.txt",
                "/bkt/other.txt",
                false,
            ),
            ("/bkt", Method::DELETE, "/bkt/obj.txt", "/bkt/obj.txt", true),
            // A read may move within its container and nowhere else.
            ("/bkt", Method::HEAD, "/bkt/obj.txt", "/bkt/moved.txt", true),
            (
                "/bkt",
                Method::HEAD,
                "/bkt/obj.txt",
                "/other/obj.txt",
                false,
            ),
            // A container whose name merely starts as this one's does.
            ("/bkt", Method::HEAD, "/bkt/obj.txt", "/bkt2/obj.txt", false),
            // An endpoint with a path of its own: the container is the
            // segment after it, and a sibling container is another one.
            (
                "/gateway/bkt",
                Method::HEAD,
                "/gateway/bkt/obj.txt",
                "/gateway/bkt/moved.txt",
                true,
            ),
            (
                "/gateway/bkt",
                Method::HEAD,
                "/gateway/bkt/obj.txt",
                "/gateway/other/obj.txt",
                false,
            ),
            // Path-style addressing: the account, then the container.
            (
                "/acct/bkt",
                Method::HEAD,
                "/acct/bkt/obj.txt",
                "/acct/other/obj.txt",
                false,
            ),
            // Host-style addressing of a container named as the account is.
            (
                "/acct",
                Method::HEAD,
                "/acct/obj.txt",
                "/acct/moved.txt",
                true,
            ),
            (
                "/acct",
                Method::HEAD,
                "/acct/obj.txt",
                "/other/obj.txt",
                false,
            ),
            // A request outside every container the connection addresses is
            // signed again only for exactly what it asked for.
            ("/bkt", Method::GET, "/?comp=list", "/?comp=list", true),
            (
                "/bkt",
                Method::GET,
                "/?comp=list",
                "/other?comp=list",
                false,
            ),
        ] {
            let case = format!("{method} {first} -> {location} (container at {scope})");
            let home = ScriptedHttpServer::spawn_sequence(vec![
                Some(
                    CannedHttpResponse::new("307 Temporary Redirect", "")
                        .with_header("Location", location),
                ),
                Some(
                    CannedHttpResponse::new("202 Accepted", "")
                        .with_header("x-ms-request-id", "req-1"),
                ),
            ]);
            let client = scoped_shared_key_client(home.endpoint(), scope);
            let canonical_path = first.split_once('?').map_or(first, |(path, _)| path);
            client
                .send(request_for(&method, home.endpoint(), first, canonical_path))
                .await
                .unwrap_or_else(|error| panic!("{case}: {error:?}"));

            let requests = home.requests();
            assert_eq!(requests.len(), 2, "{case}");
            let (sent, hop) = (requests[0].to_lowercase(), requests[1].to_lowercase());
            assert!(sent.contains("authorization: sharedkey acct:"), "{sent}");
            assert_eq!(
                hop.contains("authorization: sharedkey acct:"),
                signed,
                "{case}: {hop}"
            );
            if !signed {
                assert!(
                    !hop.contains("x-ms-"),
                    "{case}: an unsigned hop carries nothing the account signed with: {hop}"
                );
            }
        }
    }

    /// A request pinned to a version is answered for that version or not at
    /// all. A hop on the account's origin that drops the pin names the
    /// current blob, and one that changes it names another version; either
    /// answer would be reported under the pin the caller gave. Leaving the
    /// hop unsigned would not prevent that where the container is public,
    /// so the operation fails and the hop is never sent.
    #[tokio::test]
    async fn a_redirect_that_drops_or_changes_a_version_pin_fails_the_request() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        const VERSION: &str = "2024-01-01T00:00:00.0000000Z";
        let pinned = format!("/bkt/obj.txt?versionid={VERSION}");
        for method in [Method::HEAD, Method::GET, Method::DELETE] {
            for location in [
                "/bkt/obj.txt",
                "/bkt/obj.txt?versionid=2025-06-06T00:00:00.0000000Z",
                "/bkt/obj.txt?comp=metadata",
                "/bkt/moved.txt",
                // The pin beside a second value is not the pin.
                "/bkt/obj.txt?versionid=2024-01-01T00:00:00.0000000Z&versionid=other",
            ] {
                let home = ScriptedHttpServer::spawn_sequence(vec![
                    Some(
                        CannedHttpResponse::new("307 Temporary Redirect", "")
                            .with_header("Location", location),
                    ),
                    // What a public container would answer the hop, signed
                    // or not: the current blob.
                    Some(
                        CannedHttpResponse::new("200 OK", "")
                            .with_header("x-ms-request-id", "req-1"),
                    ),
                ]);
                let client = scoped_shared_key_client(home.endpoint(), "/bkt");
                let sent = client
                    .send(request_for(
                        &method,
                        home.endpoint(),
                        &pinned,
                        "/bkt/obj.txt",
                    ))
                    .await;
                let Err(error) = sent else {
                    panic!("{method} -> {location}: another version is not the one asked for");
                };
                assert_eq!(
                    error.code(),
                    ErrorCode::Unsupported,
                    "{method} -> {location}: the same redirect would answer a retry"
                );
                assert!(
                    error.message().contains("pinned to a version")
                        && !error.message().contains(home.endpoint())
                        && !error.message().contains("/bkt"),
                    "{method} -> {location}: the refusal names no URL: {}",
                    error.message()
                );
                assert_eq!(
                    home.hits(),
                    1,
                    "{method} -> {location}: the hop is never sent"
                );
            }
        }
    }

    /// A SAS may itself name the version (`versionid` among its
    /// parameters), and a `Location` does not have to repeat the SAS. The
    /// hop is judged as it goes on the wire, with the SAS back on it: the
    /// version is still named, once, so the hop is followed. That holds
    /// however the `Location` spells the value, and when the address pins
    /// the same version the SAS names. A `Location` that names another
    /// version, or repeats the selector, is refused.
    #[tokio::test]
    async fn a_version_named_by_the_sas_is_judged_after_the_sas_is_reapplied() {
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer, request_target};

        const VERSIONED_SAS: &str =
            "versionid=2024-01-01T00%3A00%3A00.0000000Z&sv=2022-11-02&sr=bv&sp=r&sig=fixture";
        const REST_OF_SAS: &str = "sv=2022-11-02&sr=bv&sp=r&sig=fixture";
        const PIN: &str = "versionid=2024-01-01T00%3A00%3A00.0000000Z";
        // The same version, written with literal colons.
        const PIN_UNESCAPED: &str = "versionid=2024-01-01T00:00:00.0000000Z";
        let unpinned = "/bkt/obj.txt";
        // The address pins the version the SAS names as well.
        let pinned = format!("/bkt/obj.txt?{PIN}");
        let with_whole_sas = format!("/bkt/moved.txt?{VERSIONED_SAS}");
        // The pin as the `Location` wrote it, then the SAS without its own
        // copy.
        let with_pin_once = format!("/bkt/moved.txt?{PIN}&{REST_OF_SAS}");
        let with_unescaped_pin_once = format!("/bkt/moved.txt?{PIN_UNESCAPED}&{REST_OF_SAS}");
        let echoes_pin = format!("/bkt/moved.txt?{PIN}");
        let echoes_pin_unescaped = format!("/bkt/moved.txt?{PIN_UNESCAPED}");
        let repeats_pin = format!("/bkt/moved.txt?{PIN}&{PIN}");
        for (first, location, hop) in [
            // The `Location` leaves the SAS out: it goes back whole.
            (unpinned, "/bkt/moved.txt", Some(with_whole_sas.as_str())),
            // The `Location` repeats the version and leaves the rest out:
            // the hop names the version once and carries one signature.
            (unpinned, echoes_pin.as_str(), Some(with_pin_once.as_str())),
            // The same, spelled differently from the SAS: the values are
            // compared decoded, and the hop keeps the redirect's spelling.
            (
                unpinned,
                echoes_pin_unescaped.as_str(),
                Some(with_unescaped_pin_once.as_str()),
            ),
            // The address, the SAS and the `Location` all name the version:
            // the first request carries it twice, the hop once.
            (
                pinned.as_str(),
                echoes_pin.as_str(),
                Some(with_pin_once.as_str()),
            ),
            (
                pinned.as_str(),
                "/bkt/moved.txt",
                Some(with_whole_sas.as_str()),
            ),
            // Another version, or the version twice, is not the one pinned.
            (
                unpinned,
                "/bkt/moved.txt?versionid=2025-06-06T00%3A00%3A00.0000000Z",
                None,
            ),
            (unpinned, repeats_pin.as_str(), None),
            (
                pinned.as_str(),
                "/bkt/moved.txt?versionid=2025-06-06T00%3A00%3A00.0000000Z",
                None,
            ),
        ] {
            let location_case = location;
            let location = format!("{first} -> {location_case}");
            let location = location.as_str();
            let home = ScriptedHttpServer::spawn_sequence(vec![
                Some(
                    CannedHttpResponse::new("307 Temporary Redirect", "")
                        .with_header("Location", location_case),
                ),
                Some(CannedHttpResponse::new("200 OK", "").with_header("x-ms-request-id", "req-1")),
            ]);
            let mut bundle = SecretBundle::default();
            bundle.fields.insert(
                "sas_token".into(),
                SecretValue::Bytes(SecretBytes(VERSIONED_SAS.as_bytes().to_vec())),
            );
            let auth = AzureAuth::resolve(&bundle).expect("SAS auth resolves");
            let client = AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
                .expect("client builds");
            let sent = client
                .send(request_for(
                    &Method::HEAD,
                    home.endpoint(),
                    first,
                    "/bkt/obj.txt",
                ))
                .await;
            let requests = home.requests();
            // The SAS follows whatever query the address has.
            let joined = if first.contains('?') { '&' } else { '?' };
            assert_eq!(
                request_target(&requests[0]),
                Some(format!("{first}{joined}{VERSIONED_SAS}").as_str())
            );
            match hop {
                Some(hop) => {
                    assert!(sent.is_ok(), "{location}: the hop names the pinned version");
                    assert_eq!(requests.len(), 2, "{location}");
                    assert_eq!(
                        request_target(&requests[1]),
                        Some(hop),
                        "{location}: the hop names the version once, beside one signature"
                    );
                    assert_eq!(requests[1].matches("versionid=").count(), 1, "{location}");
                    assert_eq!(requests[1].matches("sig=").count(), 1, "{location}");
                }
                None => {
                    let Err(error) = sent else {
                        panic!("{location}: two versions are not the one asked for");
                    };
                    assert_eq!(error.code(), ErrorCode::Unsupported, "{location}");
                    assert_eq!(requests.len(), 1, "{location}: the hop is never sent");
                }
            }
        }
    }

    /// A `303`, or a `301`/`302` answered to a `POST`, turns the request
    /// into a `GET`. Following it would end a `DELETE` as a signed read of
    /// the blob it was to delete, and report the read's success as the
    /// delete's. The operation fails instead, and nothing is sent after the
    /// redirect.
    #[tokio::test]
    async fn a_redirect_that_changes_the_method_of_a_mutation_fails_it() {
        use ovstorage_plugin_test::{CannedHttpResponse, ScriptedHttpServer};

        for (method, status) in [
            (Method::DELETE, "303 See Other"),
            (Method::PUT, "303 See Other"),
            (Method::POST, "301 Moved Permanently"),
            (Method::POST, "302 Found"),
        ] {
            let home = ScriptedHttpServer::spawn_sequence(vec![
                Some(CannedHttpResponse::new(status, "").with_header("Location", "/bkt/obj.txt")),
                // What a followed hop would be answered: the blob, read.
                Some(
                    CannedHttpResponse::new("200 OK", "nine byte")
                        .with_header("x-ms-request-id", "req-1"),
                ),
            ]);
            let client = scoped_shared_key_client(home.endpoint(), "/bkt");
            let sent = client
                .send(request_for(
                    &method,
                    home.endpoint(),
                    "/bkt/obj.txt",
                    "/bkt/obj.txt",
                ))
                .await;
            let Err(error) = sent else {
                panic!("{method} {status}: a mutation redirected into a read has not happened");
            };
            assert_eq!(
                error.code(),
                ErrorCode::Unsupported,
                "{method} {status}: a mutation that may have been applied is not sent again"
            );
            assert!(
                error.message().contains(method.as_str())
                    && error.message().contains("GET")
                    && !error.message().contains(home.endpoint())
                    && !error.message().contains("/bkt"),
                "{method} {status}: the refusal names no URL: {}",
                error.message()
            );
            assert_eq!(
                home.hits(),
                1,
                "{method} {status}: nothing follows the redirect"
            );
        }
    }

    /// A chain that leaves the origin and COMES BACK records no evidence.
    ///
    /// This is the case a final-URL comparison cannot see, and the reason the
    /// hop is observed as it happens: the chain ends on exactly the URL that was
    /// signed, so the URLs match. The other origin is sent no `Authorization`
    /// header, and the hop that returns carries it again, as the shared
    /// redirect rule has it. The answer is still not evidence: azure withholds
    /// it for any redirect ([`note_redirected`]), because a credential bound
    /// to the URL does not have to survive a hop the way the header does.
    #[tokio::test]
    async fn a_redirect_that_returns_to_the_signed_url_records_no_evidence() {
        use base64::Engine as _;
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // The far side of the bounce: a different origin, which sends the
        // request straight back to where it came from.
        let away = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let away_url = format!("http://{}", away.local_addr().unwrap());
        let home = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let home_url = format!("http://{}", home.local_addr().unwrap());

        let bounce_out = format!(
            "HTTP/1.1 302 Found\r\nLocation: {away_url}/away\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n"
        );
        let bounce_back = format!(
            "HTTP/1.1 302 Found\r\nLocation: {home_url}/bkt/obj.txt\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n"
        );
        // The final leg: a stamped 200, as an anonymously readable blob answers.
        const PUBLIC_OK: &str = "HTTP/1.1 200 OK\r\nx-ms-request-id: req-1\r\n\
             etag: \"0x8DCF\"\r\ncontent-length: 0\r\nconnection: close\r\n\r\n";

        let carried_auth_on_final_leg = Arc::new(std::sync::Mutex::new(None::<bool>));
        let observed = Arc::clone(&carried_auth_on_final_leg);
        let carried_auth_away = Arc::new(std::sync::Mutex::new(None::<bool>));
        let observed_away = Arc::clone(&carried_auth_away);
        tokio::spawn(async move {
            for (index, reply) in [bounce_out.as_str(), PUBLIC_OK].into_iter().enumerate() {
                let Ok((mut stream, _)) = home.accept().await else {
                    return;
                };
                // Read until the head is complete rather than once: a single
                // `read` is not guaranteed to deliver it, and treating a short
                // read as "no authorization header" would make the control pass
                // for the wrong reason — its passing value is `Some(false)`.
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                if index == 1 {
                    let head = String::from_utf8_lossy(&raw).to_lowercase();
                    assert!(
                        head.contains("\r\n\r\n"),
                        "control: the final leg's request head must be complete"
                    );
                    *observed.lock().expect("poisoned") = Some(head.contains("authorization:"));
                }
                let _ = stream.write_all(reply.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });
        tokio::spawn(async move {
            if let Ok((mut stream, _)) = away.accept().await {
                // Read until the head is complete, as on the home side.
                let mut raw = Vec::new();
                let mut buf = [0u8; 4096];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            raw.extend_from_slice(&buf[..n]);
                            if raw.windows(4).any(|w| w == b"\r\n\r\n") {
                                break;
                            }
                        }
                    }
                }
                let head = String::from_utf8_lossy(&raw).to_lowercase();
                if head.contains("\r\n\r\n") {
                    *observed_away.lock().expect("poisoned") =
                        Some(head.contains("authorization:") || head.contains("x-ms-"));
                }
                let _ = stream.write_all(bounce_back.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "account_key".into(),
            SecretValue::Bytes(SecretBytes(
                base64::engine::general_purpose::STANDARD
                    .encode(b"0123456789abcdef")
                    .into_bytes(),
            )),
        );
        let auth = AzureAuth::resolve(&bundle).expect("shared key auth resolves");
        let client = AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
            .expect("client builds");

        let evidence = Arc::new(OperationEvidence::default());
        let canonical_path = "/acct/bkt/obj.txt".to_string();
        let response = with_operation_evidence(evidence.clone(), async {
            client
                .send(AzureRequest {
                    method: Method::HEAD,
                    class: RequestClass::Metadata,
                    url: format!("{home_url}/bkt/obj.txt"),
                    canonical_path: &canonical_path,
                    canonical_query: vec![],
                    extra_headers: vec![],
                    content_type: None,
                    content_md5: None,
                    if_match: None,
                    if_none_match: None,
                    range: None,
                    body: None,
                })
                .await
        })
        .await
        .expect("the chain is followed and answered");

        // Controls — the chain really did return to the signed URL with a
        // stamped 200, the other origin received neither the signature nor an
        // `x-ms-*` header, and the returning hop carried the signature again.
        // Without them the absent acceptance would prove nothing.
        assert_eq!(response.status, 200, "control: the final leg is served");
        assert_eq!(
            carried_auth_away.lock().expect("poisoned").take(),
            Some(false),
            "control: a hop to another origin carries nothing the client signed with"
        );
        assert_eq!(
            carried_auth_on_final_leg.lock().expect("poisoned").take(),
            Some(true),
            "control: the hop back to the signed origin is credentialed again"
        );

        assert!(
            !evidence.saw_acceptance(),
            "a redirected answer is not proof of the credential, whatever it carried"
        );
    }

    /// A SAME-ORIGIN redirect records no evidence, and azure diverges from the
    /// gcs sibling here on purpose.
    ///
    /// gcs credits a same-origin hop because its credential is an OAuth bearer
    /// in a header, which reqwest re-sends unchanged and which does not depend
    /// on the path. Azure's does: `SharedKey` signs an HMAC over the canonical
    /// path and query, and a SAS carries the credential IN the query. So a
    /// path-rewriting proxy re-sends a signature for the WRONG resource, the
    /// service answers `403 AuthenticationFailed`, and recording that as a
    /// refusal would advance this connection's epoch on every request and park
    /// it for ever.
    ///
    /// Asserted on the epoch directly, because that is the property: a
    /// connection-level check cannot see a single refusal, only a concurrent
    /// operation could — and the epoch is what such an operation would read.
    #[tokio::test]
    async fn a_same_origin_redirect_advances_no_refusal_epoch() {
        use base64::Engine as _;
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // One server: the first request is bounced to another path on the SAME
        // origin, and the rewritten path answers as azure answers a signature
        // that does not cover it.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        const BOUNCE: &str = "HTTP/1.1 302 Found\r\nLocation: /v2/bkt/obj.txt\r\n\
             content-length: 0\r\nconnection: close\r\n\r\n";
        tokio::spawn(async move {
            for expected in [BOUNCE, REWRITTEN_REFUSAL] {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let _ = stream.write_all(expected.as_bytes()).await;
                let _ = stream.shutdown().await;
            }
        });

        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "account_key".into(),
            SecretValue::Bytes(SecretBytes(
                base64::engine::general_purpose::STANDARD
                    .encode(b"0123456789abcdef")
                    .into_bytes(),
            )),
        );
        let auth = AzureAuth::resolve(&bundle).expect("shared key auth resolves");
        let client = AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
            .expect("client builds");
        let epoch_before = client.refusal_epoch();

        let canonical_path = "/acct/bkt/obj.txt".to_string();
        let response = client
            .send(AzureRequest {
                method: Method::HEAD,
                class: RequestClass::Metadata,
                url: format!("{url}/bkt/obj.txt"),
                canonical_path: &canonical_path,
                canonical_query: vec![],
                extra_headers: vec![],
                content_type: None,
                content_md5: None,
                if_match: None,
                if_none_match: None,
                range: None,
                body: None,
            })
            .await
            .expect("the redirect is followed and answered");

        // Control — the redirect really was followed and really was refused, so
        // the unchanged epoch is a property of the rule and not of a request
        // that never happened.
        assert_eq!(response.status, 403, "control: the rewrite is refused");
        assert_eq!(
            client.refusal_epoch(),
            epoch_before,
            "a refusal provoked by a rewritten path must not condemn the \
             credential: the signature never covered that resource"
        );
    }

    /// Two operations sharing one connection, and the asymmetry between what
    /// each half of the evidence is allowed to see.
    ///
    /// The connection is one `AzureClient` — clones share it, and under the
    /// broker two unrelated remote callers can drive it at once. ACCEPTANCE
    /// must not cross between them: a connection-wide tally would let a caller
    /// whose own operation touched no service be vindicated by its neighbour's
    /// request, and promotion is unrecoverable here. REFUSAL must cross: the
    /// credential is one object, so the 403 answered to one caller condemns it
    /// for both, and the caller that merely avoided hearing it must not promote
    /// on that.
    ///
    /// Both requests are in flight simultaneously — each responder waits on a
    /// barrier for the other to have been reached before answering — so the two
    /// verdicts genuinely overlap rather than queueing. The assertions are read
    /// from each operation's own sink after both have finished, so a
    /// connection-wide acceptance tally fails them whichever operation lands
    /// first; the barrier buys realism, not the bite.
    #[tokio::test]
    async fn concurrent_operations_do_not_share_evidence() {
        use base64::Engine as _;
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::sync::Barrier;

        async fn responder(response: &'static str, barrier: Arc<Barrier>) -> String {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            tokio::spawn(async move {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let mut buf = [0u8; 4096];
                    let _ = stream.read(&mut buf).await;
                    // Hold the answer until BOTH requests have arrived.
                    barrier.wait().await;
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                }
            });
            url
        }

        let barrier = Arc::new(Barrier::new(2));
        let accepting = responder(
            "HTTP/1.1 200 OK\r\nx-ms-request-id: 1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed\r\n\
             content-length: 0\r\n\r\n",
            barrier.clone(),
        )
        .await;
        let refusing = responder(
            "HTTP/1.1 403 Forbidden\r\nx-ms-error-code: AuthenticationFailed\r\n\
             x-ms-request-id: 1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed\r\n\
             content-length: 0\r\n\r\n",
            barrier.clone(),
        )
        .await;

        // One connection, one credential, shared by both operations.
        let mut bundle = SecretBundle::default();
        bundle.fields.insert(
            "account_key".into(),
            SecretValue::Bytes(SecretBytes(
                base64::engine::general_purpose::STANDARD
                    .encode(b"0123456789abcdef")
                    .into_bytes(),
            )),
        );
        let auth = AzureAuth::resolve(&bundle).expect("shared key auth resolves");
        let client = Arc::new(
            AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
                .expect("client builds"),
        );

        async fn one(client: Arc<AzureClient>, url: String) -> Arc<OperationEvidence> {
            let evidence = Arc::new(OperationEvidence::default());
            let canonical_path = "/acct/bkt/obj.txt".to_string();
            with_operation_evidence(evidence.clone(), async move {
                let _ = client
                    .send(AzureRequest {
                        method: Method::HEAD,
                        class: RequestClass::Metadata,
                        url: format!("{url}/bkt/obj.txt"),
                        canonical_path: &canonical_path,
                        canonical_query: vec![],
                        extra_headers: vec![],
                        content_type: None,
                        content_md5: None,
                        if_match: None,
                        if_none_match: None,
                        range: None,
                        body: None,
                    })
                    .await;
            })
            .await;
            evidence
        }

        let epoch_before = client.refusal_epoch();
        let (accepted_op, refused_op) = tokio::join!(
            one(client.clone(), accepting),
            one(client.clone(), refusing),
        );

        assert!(
            accepted_op.saw_acceptance(),
            "the accepted operation saw its own acceptance"
        );
        assert!(
            !refused_op.saw_acceptance(),
            "the refused operation must NOT be vindicated by its neighbour's \
             acceptance — acceptance is the operation's own"
        );
        // Refusal is the connection's, so the neighbour's 403 is visible to
        // BOTH witnesses and vetoes both promotions. That asymmetry is
        // deliberate: the credential is one object, and an operation that
        // merely avoided hearing the refusal must not promote on that.
        assert_eq!(
            client.refusal_epoch(),
            epoch_before + 1,
            "a refusal answered to either caller condemns the shared credential"
        );
    }

    /// An IdP that refuses the grant does so BEFORE any storage response
    /// exists, so `send` has to record the refusal itself or the promotion veto
    /// never sees it — and an operation whose earlier request was accepted
    /// would look like one with an acceptance and no refusal.
    #[tokio::test]
    async fn a_refused_entra_grant_counts_as_a_refusal() {
        use crate::auth::AzureAuth;
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // A token endpoint that refuses the client credentials outright.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let entra_host = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let body = "{\"error\":\"invalid_client\"}";
                let response = format!(
                    "HTTP/1.1 400 Bad Request\r\ncontent-type: application/json\r\n\
                     connection: close\r\ncontent-length: {}\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes()).await;
            }
        });

        let mut bundle = SecretBundle::default();
        for (key, value) in [
            ("tenant_id", "tenant-uuid"),
            ("client_id", "client-uuid"),
            ("client_secret", "secret-value"),
        ] {
            bundle.fields.insert(
                key.into(),
                SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
            );
        }
        let mut auth = AzureAuth::resolve(&bundle).expect("oauth auth resolves");
        auth.set_entra_host_for_test(entra_host);
        let client = AzureClient::new("acct".into(), auth, None, None, CONNECT_TIMEOUT)
            .expect("client builds");

        let canonical_path = "/acct/bkt/obj.txt".to_string();
        let evidence = Arc::new(OperationEvidence::default());
        let epoch_before = client.refusal_epoch();
        let outcome = with_operation_evidence(evidence.clone(), async {
            client
                .send(AzureRequest {
                    method: Method::HEAD,
                    class: RequestClass::Metadata,
                    url: "http://127.0.0.1:1/bkt/obj.txt".into(),
                    canonical_path: &canonical_path,
                    canonical_query: vec![],
                    extra_headers: vec![],
                    content_type: None,
                    content_md5: None,
                    if_match: None,
                    if_none_match: None,
                    range: None,
                    body: None,
                })
                .await
        })
        .await;
        assert!(
            outcome.is_err(),
            "the grant was refused; send must not succeed"
        );
        assert_eq!(
            client.refusal_epoch(),
            epoch_before + 1,
            "a refused Entra grant must move the connection's refusal epoch"
        );
        assert!(
            !evidence.saw_acceptance(),
            "nothing was accepted; the grant never produced a request"
        );
    }

    #[tokio::test]
    async fn entra_and_bearer_payloads_go_direct_while_bearer_metadata_uses_the_cache_client() {
        use ovstorage_plugin::{SecretBundle, SecretBytes, SecretValue};
        use ovstorage_plugin_test::{
            CannedHttpResponse, ProxyMode, ScriptedForwardProxy, ScriptedHttpServer,
            request_has_header,
        };

        let entra = ScriptedHttpServer::spawn(CannedHttpResponse::json(
            "200 OK",
            r#"{"access_token":"direct-token","expires_in":3600}"#,
        ));
        let proxy = ScriptedForwardProxy::spawn(ProxyMode::Canned(
            CannedHttpResponse::new("200 OK", "")
                .with_header("x-ms-request-id", "cache-request")
                .with_header("x-cache-status", "HIT"),
        ));
        let origin = ScriptedHttpServer::spawn(
            CannedHttpResponse::new("200 OK", "usd-bytes")
                .with_header("x-ms-request-id", "origin-request"),
        );

        let mut bundle = SecretBundle::default();
        for (key, value) in [
            ("tenant_id", "tenant-uuid"),
            ("client_id", "client-uuid"),
            ("client_secret", "secret-value"),
        ] {
            bundle.fields.insert(
                key.into(),
                SecretValue::Bytes(SecretBytes(value.as_bytes().to_vec())),
            );
        }
        let mut auth = AzureAuth::resolve(&bundle).expect("oauth auth resolves");
        auth.set_entra_host_for_test(entra.endpoint().to_string());
        let cache = ContentCache::parse(proxy.endpoint(), true).expect("cache config parses");
        let client = AzureClient::new("acct".into(), auth, None, Some(cache), CONNECT_TIMEOUT)
            .expect("client builds");

        assert_eq!(client.bearer_token().await.unwrap(), "direct-token");
        assert_eq!(
            entra.hits(),
            1,
            "the direct Entra endpoint receives the grant"
        );
        assert_eq!(
            proxy.hits(),
            0,
            "the content cache never receives the grant"
        );

        let canonical_path = "/acct/assets/a.usd".to_string();
        let request = |class, url: String| AzureRequest {
            method: Method::GET,
            class,
            url,
            canonical_path: &canonical_path,
            canonical_query: vec![],
            extra_headers: vec![],
            content_type: None,
            content_md5: None,
            if_match: None,
            if_none_match: None,
            range: None,
            body: None,
        };
        let response = client
            .send(request(
                RequestClass::Metadata,
                "https://acct.blob.core.windows.net/assets/a.usd".into(),
            ))
            .await
            .expect("storage metadata is answered through the cache");
        assert_eq!(response.status, 200);
        assert_eq!(entra.hits(), 1, "the cached bearer avoids another grant");
        assert_eq!(
            proxy.hits(),
            1,
            "the storage metadata read reaches the content cache"
        );
        let requests = proxy.requests();
        assert!(
            requests[0]
                .starts_with("GET http://acct.blob.core.windows.net/assets/a.usd HTTP/1.1\r\n"),
            "the signed HTTPS origin is flipped only on the proxy transmit: {}",
            requests[0]
        );
        assert!(request_has_header(
            &requests[0],
            "Authorization",
            "Bearer direct-token"
        ));
        assert!(request_has_header(
            &requests[0],
            "Cache-Control",
            "no-cache, no-store"
        ));

        // The bearer authorizes the account and the cache key leaves it out,
        // so no cache could ever store a bearer-authorized body: it goes
        // direct to the origin and the bearer never crosses the proxy hop.
        let response = client
            .send(request(
                RequestClass::Data,
                format!("{}/assets/a.usd", origin.endpoint()),
            ))
            .await
            .expect("bearer payload read is answered by the origin");
        assert_eq!(response.status, 200);
        assert_eq!(response.body, b"usd-bytes");
        assert_eq!(
            proxy.hits(),
            1,
            "the bearer payload never reaches the cache"
        );
        let direct = origin.requests();
        assert_eq!(direct.len(), 1, "got {direct:?}");
        assert!(
            direct[0].starts_with("GET /assets/a.usd HTTP/1.1\r\n"),
            "the origin receives the read directly: {}",
            direct[0]
        );
        assert!(request_has_header(
            &direct[0],
            "Authorization",
            "Bearer direct-token"
        ));
        assert!(
            !direct[0]
                .to_ascii_lowercase()
                .contains("\r\ncache-control:"),
            "a direct read carries no cache directive: {}",
            direct[0]
        );
    }

    /// The veto is broader than the parking rule, on purpose: its cost is a
    /// delayed promotion, while the cost of missing a refusal is a connection
    /// reporting `Authenticated` on a dead credential.
    #[test]
    fn any_ambiguous_refusal_vetoes_a_promotion() {
        assert!(vetoes_promotion(401, None));
        assert!(vetoes_promotion(403, Some("AuthenticationFailed")));
        assert!(
            vetoes_promotion(403, Some("AuthorizationFailure")),
            "Azurite's failed-signature shape is not in the parking list"
        );
        assert!(
            vetoes_promotion(403, None),
            "a 403 stripped of its code could be either; withhold the promotion"
        );
        // Identified, then scoped: authorization, not authentication.
        for scope in [
            "AuthorizationPermissionMismatch",
            "AuthorizationResourceTypeMismatch",
            "AuthorizationSourceIPMismatch",
            "InsufficientAccountPermissions",
        ] {
            assert!(
                !vetoes_promotion(403, Some(scope)),
                "{scope} identified the caller first"
            );
        }
        // Not refusals at all.
        for status in [200, 404, 409, 412, 429, 500, 503] {
            assert!(!vetoes_promotion(status, None), "{status} is no verdict");
        }
    }

    /// The origin gate: a response nobody at Azure produced proves nothing,
    /// however friendly its status. This is what excludes an SSO portal or a
    /// proxy answering on the service's behalf.
    #[test]
    fn a_response_without_azure_origin_headers_is_not_proof() {
        let empty = HeaderMap::new();
        for status in [200, 204, 409, 412, 416] {
            assert!(
                !proves_credentials(status, &empty),
                "{status} without x-ms-request-id is not Azure's answer"
            );
        }
    }
}
