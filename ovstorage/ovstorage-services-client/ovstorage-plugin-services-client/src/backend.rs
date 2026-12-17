// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `Backend` impl: maps ovstorage SPI calls to Omniverse Storage Service gRPC RPCs.

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::Arc;

use bytes::Bytes;
use futures::{FutureExt as _, Stream, StreamExt};
use ovstorage_plugin::{
    AccessDecision, AccessOps, AddressRoot, AddressRootsChange, AddressVisibility,
    BackendAddressRootsStream, BackendChangeEvent, BackendItemInfo, Body, BodyStream, Capabilities,
    ChangeKind, ChecksumSet, ConnectionId, CopyOptions, CreateDirectoryOptions,
    DeleteDirectoryOptions, DeleteOptions, Error, ErrorCode, ErrorContext, EtagStrength,
    HttpRequest, IfDestExists, InfoFields, ListOptions, ListStream, ListVersionsOptions,
    MESSAGE_METADATA_KEY, ObjectInfo, ObjectKind, PartialStage, ReadOptions, ReadRedirect,
    ReadResult, RedactedUrl, RedirectBodySource, RedirectCredential, RedirectResultBatch,
    RedirectScope, RenameOptions, ResolvedTarget, ResponseParsing, Result, ResultCapture,
    RollbackEffect, RouteSource, StageOutcome, StatOptions, SystemMetadata, UpdateMetadataOptions,
    UserMetadata, WatchDirectoryOptions, WriteOptions, WriteRedirect, WriteRedirectBatch,
    WriteResult, WriteStep, race_cancel, validate_redirect_results,
};
use ovstorage_services_protos::nvidia::omniverse::notifications::consumer::v1beta as notif;
use ovstorage_services_protos::nvidia::omniverse::storage::{
    filefolder::v1alpha as ff, fileobject::v1alpha as fo, metadata::v1alpha as md,
    versioning::v1alpha as ver,
};

use tokio_stream::wrappers::ReceiverStream;
use tokio_util::sync::CancellationToken;
use url::Url;

use crate::auth::BearerIdentity;
use crate::convert::{
    committed_metadata_uri, etag_strength, fields_from_metadata, map_status, non_empty_identity,
    object_info_from, require_etag_only_if_match, require_field, resource_identity_from,
};
use crate::multipart::{Continuation, ContinuationKind};
use crate::overload::{propagate_pushback, read_message, with_pushback_scope};
use crate::setup::{PhaseTimer, ROOT_PROBE_CONCURRENCY, with_setup_deadline};
use crate::transport::OmniverseStorageTransport;

/// Default chunk size for streaming writes. Each chunk maps 1:1 to a gRPC
/// `WriteRequest`. Storage-core itself doesn't impose a hard cap, but the
/// 4 MiB default keeps tonic's per-message buffer modest.
const WRITE_CHUNK_SIZE: usize = 4 * 1024 * 1024;

/// User-metadata key the Omniverse Storage Service uses to publish a
/// per-object access-control list. Matches the C++ provider's
/// `kMetadataKeyAcl` at `StorageProvider.cpp:168`.
const ACL_METADATA_KEY: &str = "acl";

/// The counts and flags one stash warning carries.
///
/// A struct rather than nine positional parameters: four of them are `usize`
/// and three are `bool`, so a transposed pair would compile silently and
/// mislabel an operator's only record of the failure. Named fields do not make
/// that impossible — nothing stops `failed: caller_total` — but they move the
/// mistake from invisible ordering to a name the reader can check, which is the
/// same reason the remedy and the failed stage are types rather than strings.
struct MetadataStashWarning<'a> {
    /// Keys that failed, over the whole map including the host's own.
    failed: usize,
    /// Keys attempted, over the whole map.
    total: usize,
    /// Keys OUTSIDE the reserved namespace that failed — the ones a
    /// `PartialCompletion` reports on.
    ///
    /// "Caller" is shorthand: the test is the namespace, not provenance, so a
    /// caller that sets its own `ovstorage_` key is counted with the host's.
    /// A different denominator from `failed`, which counts the whole map —
    /// equal to it whenever no reserved key was involved, smaller when one was.
    caller_failed: usize,
    /// Keys outside the reserved namespace.
    caller_total: usize,
    /// Whichever key failed first, reserved or not. Meaningless when
    /// `service_unreachable` is set, since no key was individually refused.
    sample_key: &'a str,
    /// Whether `ovstorage_modified_by` was among the failures. Called out
    /// separately because the sample is whichever key iterated first, which
    /// for a `HashMap` is not a stable choice, so without the flag the one key
    /// an operator cares about could be masked by a neighbour.
    attribution_failed: bool,
    /// True exactly when every failure was in the reserved namespace, so the
    /// write was downgraded from an error to `Ok` and the caller was
    /// deliberately not told.
    exempted: bool,
    /// The metadata service could not be reached at all, which took every key
    /// with it — the one case where `keys_failed == keys_total` without any key
    /// having been individually refused.
    ///
    /// An explicit flag rather than an empty `sample_key`: nothing rejects an
    /// empty metadata key from a caller, so emptiness was a sentinel a caller
    /// could forge.
    service_unreachable: bool,
    /// The sampled key's failure message.
    reason: &'a str,
}

/// Report post-commit metadata stashes that did not land. The object is already
/// written when these run, so the keys keep whatever the object carried before,
/// which for `ovstorage_modified_by` on an overwrite is the previous writer.
///
/// This warning is the operator's copy of the failure. When a CALLER key
/// failed, the caller also gets `ErrorCode::PartialCompletion` carrying the
/// same fact as a typed payload; when only reserved-namespace keys failed the
/// caller gets `Ok` and this warning is the only record, which `exempted`
/// marks. The two exist because they reach different audiences: the warning
/// has the counts and the flags and reaches a log, the error reaches the code
/// that issued the write. A `message` stash reaches neither: `stash_message`
/// discards every failure without warning, because that field is droppable by
/// contract.
///
/// One record per stash, not per key: the key set comes from a continuation the
/// caller supplied, so a per-key line lets a caller choose how many records a
/// failing metadata service emits. The address is deliberately absent — the
/// caller's span already carries the redacted one.
fn warn_metadata_stash_failed(warning: MetadataStashWarning<'_>) {
    let MetadataStashWarning {
        failed,
        total,
        caller_failed,
        caller_total,
        sample_key,
        attribution_failed,
        exempted,
        service_unreachable,
        reason,
    } = warning;
    let mut key: String = sample_key.chars().take(64).collect();
    if sample_key.chars().nth(64).is_some() {
        key.push('\u{2026}');
    }
    tracing::warn!(
        target: "ovstorage::services_client",
        plugin = "omniverse-storage-service",
        metadata.keys_failed = failed,
        metadata.keys_total = total,
        // The caller's own denominator. The error reports on caller keys and
        // this warning reports on the whole map, so without both an operator
        // reading "2 of 2" here and a caller reading "1 of 1" cannot tell they
        // describe one event.
        metadata.caller_keys_failed = caller_failed,
        metadata.caller_keys_total = caller_total,
        // True when every failure was in the reserved namespace, so the write
        // was downgraded from an error to `Ok`. Without it nothing in the log
        // marks that a caller was deliberately not told.
        metadata.exempted = exempted,
        // Explicit, so an operator never has to infer "unreachable" from an
        // empty sample key — a caller can supply an empty key.
        metadata.service_unreachable = service_unreachable,
        metadata.sample_failed_key = %key,
        metadata.attribution_failed = attribution_failed,
        reason = %ovstorage_plugin::redact::redact_message(reason),
        "metadata stash after commit failed; those keys keep their prior values",
    );
}

/// What a caller can actually do about a failed metadata stash.
///
/// Modelled as data rather than sentences. The recurring defect on this PR was
/// an operator hint that recommended an action which could not succeed for the
/// cause it was attached to — three times, in two directions, with every test
/// green. Prose cannot be constrained by asserting that phrases appear in it;
/// a typed remedy can be constrained by asserting values.
///
/// The instruction sentence is a pure function of the remedy
/// ([`Remedy::instruction`]), so the only thing that can be misclassified is
/// the cause-to-remedy mapping, and that is what the tests assert.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Remedy {
    /// Issue `update_metadata` once the service is reachable.
    ApplyWithUpdateMetadata,
    /// Read the object back first, because some keys may have landed, then
    /// apply the ones that did not.
    StatThenApplyMissing,
    /// There is nothing to retry here: the service refused these keys as
    /// unimplemented, and `update_metadata` issues the very same call.
    NoneAvailableHere,
}

impl Remedy {
    /// The instruction an operator follows. Every arm must steer away from
    /// re-issuing the write, which would change the etag.
    fn instruction(self) -> &'static str {
        match self {
            Remedy::ApplyWithUpdateMetadata => {
                "Apply the metadata with update_metadata once the service is \
                 reachable, only if the supplied address's metadata scope is \
                 acceptable. At a bare address this stores versionless keys \
                 that can remain visible after later overwrites; external \
                 serialization does not make this version-exact. Version-exact \
                 repair requires the committed version's metadata URI, which \
                 this error does not carry. Do not re-issue the write, which \
                 would change the etag."
            }
            Remedy::StatThenApplyMissing => {
                "Read the keys back with a stat requesting user metadata to see which \
                 landed for the version it reports, then apply the missing \
                 ones with update_metadata only if the supplied address's \
                 metadata scope is acceptable. At a bare address this stores \
                 versionless keys that can remain visible after later \
                 overwrites; external serialization does not make this \
                 version-exact. Version-exact repair requires the committed \
                 version's metadata URI, which this error does not carry. If \
                 the service refused them for a permanent reason — permission, \
                 an invalid key — that refusal will repeat and the metadata \
                 cannot be stored as asked. Do not re-issue the write, which \
                 would change the etag."
            }
            Remedy::NoneAvailableHere => {
                "Retrying update_metadata issues the same call and fails the \
                 same way, so nothing will store these keys on this \
                 deployment. Either accept the object without them or route it \
                 to a deployment that stores user metadata. Do not re-issue \
                 the write, which would change the etag without storing \
                 anything."
            }
        }
    }

    /// Whether this remedy names `update_metadata` as the action to take.
    ///
    /// Deliberately NOT "expects it to succeed": `KeysRefused` covers every
    /// status but `Unimplemented`, including permanent ones like
    /// `PermissionDenied`, so no remedy can promise the call works. What the
    /// classification does guarantee is narrower and still worth enforcing —
    /// a cause whose keys were refused `Unimplemented` must never name
    /// `update_metadata` as the remedy, because that call provably repeats the
    /// refusal. That is the non-terminating loop.
    ///
    /// Exists to be asserted, not called: it turns the classification into a
    /// predicate a test can check, which is what the prose could not be.
    #[cfg(test)]
    fn names_update_metadata_as_the_remedy(self) -> bool {
        match self {
            Remedy::ApplyWithUpdateMetadata | Remedy::StatThenApplyMissing => true,
            Remedy::NoneAvailableHere => false,
        }
    }
}

/// Why an after-commit metadata stash failed.
///
/// Hints are keyed on **this**, not on [`StageOutcome`]: two causes share
/// `NotApplied` and need opposite remedies, so a sentence per outcome is wrong
/// for at least one producer by construction.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum MetadataStashFailure {
    /// The metadata client could not be built — a connect or discovery
    /// failure, so no RPC was dispatched.
    ///
    /// **Defensive.** In practice the transport memoises one channel per kind
    /// and never evicts it (`transport.rs`), and every caller of this path runs
    /// after a gRPC write that necessarily established that channel, so this
    /// arm is not reachable today. A later connection drop surfaces inside the
    /// per-key loop as [`MetadataStashFailure::KeysRefused`] instead. Kept
    /// because the fallible call is real and its handling should not be a
    /// guess if the memoisation ever changes.
    ClientUnavailable,
    /// Every **caller** key that failed was refused `Unimplemented`: the
    /// service does not implement metadata for them, so retrying cannot help.
    /// Scoped to caller keys because they are the only ones the remedy speaks
    /// to — a reserved key failing for some other reason alongside them does
    /// not change what the caller should do. Covers both "no caller key
    /// succeeded" and a mixed run; in either case the *failed caller* keys are
    /// the ones that can never be stored, which is what the instruction has to
    /// be true of.
    UnimplementedKeys,
    /// At least one key failed for some other reason. Any of those may have
    /// applied and reported failure on a lost response.
    KeysRefused,
}

impl MetadataStashFailure {
    /// The stage outcome this cause implies. Several causes share one, which
    /// is exactly why the remedy is not derived from it.
    fn outcome(self) -> StageOutcome {
        match self {
            // Nothing was dispatched, or the service refused outright. Neither
            // can be a lost response over a request that applied.
            MetadataStashFailure::ClientUnavailable | MetadataStashFailure::UnimplementedKeys => {
                StageOutcome::NotApplied
            }
            MetadataStashFailure::KeysRefused => StageOutcome::Unknown,
        }
    }

    /// The remedy for this cause. This mapping is the whole classification;
    /// `no_cause_names_a_remedy_that_provably_repeats_its_refusal` asserts it.
    fn remedy(self) -> Remedy {
        match self {
            MetadataStashFailure::ClientUnavailable => Remedy::ApplyWithUpdateMetadata,
            MetadataStashFailure::UnimplementedKeys => Remedy::NoneAvailableHere,
            MetadataStashFailure::KeysRefused => Remedy::StatThenApplyMissing,
        }
    }

    /// What happened, in one clause. Paired with the remedy's instruction to
    /// build the hint, so no cause carries a hand-written instruction that can
    /// drift from its remedy.
    fn situation(self) -> &'static str {
        match self {
            MetadataStashFailure::ClientUnavailable => {
                "The object is committed and readable. The metadata service \
                 could not be reached, so no key was attempted and none was \
                 stored."
            }
            MetadataStashFailure::UnimplementedKeys => {
                "The object is committed and readable. The metadata service \
                 refused the failed keys as unimplemented, so they were not \
                 stored."
            }
            MetadataStashFailure::KeysRefused => {
                "The object is committed and readable. Some keys may have been \
                 stored and some not."
            }
        }
    }
}

/// Build the `PartialCompletion` an after-commit metadata stash failure
/// surfaces. The object bytes are durable and correct; only the user-metadata
/// stage did not apply.
///
/// `rollback` is always `DestroysRequestedWork` here: the committed stage is
/// the object the caller asked for, so undoing it destroys the write itself.
fn partial_metadata_error(
    failed: usize,
    total: usize,
    cause: MetadataStashFailure,
    reason: &str,
) -> Error {
    Error::new(
        ErrorCode::PartialCompletion,
        format!(
            "omniverse-storage-service: object committed, but {failed} of {total} \
             user-metadata key(s) could not be stashed: {reason}"
        ),
    )
    .with_context(ErrorContext::Partial {
        completed: PartialStage::ObjectData,
        failed: PartialStage::UserMetadata,
        failed_outcome: cause.outcome(),
        rollback: RollbackEffect::DestroysRequestedWork,
    })
    .with_next_action(format!(
        "{} {}",
        cause.situation(),
        cause.remedy().instruction(),
    ))
}

/// Well-known metadata keys the Omniverse Storage Service stamps on every object. Mirrors
/// `kMetadataKey*` constants at `provider_omnistorage/StorageProvider.cpp:168-173`
/// and the explicit list at `_getMetadata` (`StorageProvider.cpp:5919-5920`).
const STD_KEY_CREATED_BY: &str = "created_by";
const STD_KEY_MODIFIED_BY: &str = "modified_by";
const STD_KEY_CREATED_TIMESTAMP: &str = "created_timestamp";
const STD_KEY_MODIFIED_TIMESTAMP: &str = "modified_timestamp";

const STANDARD_METADATA_KEYS: &[&str] = &[
    STD_KEY_CREATED_BY,
    STD_KEY_MODIFIED_BY,
    STD_KEY_CREATED_TIMESTAMP,
    STD_KEY_MODIFIED_TIMESTAMP,
];

/// Fields merged into a stat or listing entry from a separate `GetMetadata` read.
#[derive(Debug, Default)]
struct StandardMetadata {
    modified_by: Option<String>,
    system_metadata: SystemMetadata,
    user_metadata: UserMetadata,
}

fn wants_standard_metadata(fields: InfoFields) -> bool {
    // GetMetadata promotes service-stamped keys into system_metadata, but supplies no content-type.
    fields.intersects(InfoFields::USER_METADATA | InfoFields::MODIFIED_BY)
        || fields.contains(InfoFields::SYSTEM_METADATA)
}

fn config_kind() -> &'static str {
    crate::config::KIND
}

fn grant_all() -> AccessOps {
    AccessOps {
        read: true,
        write: true,
        delete: true,
        update_metadata: true,
    }
}

fn parse_standard_metadata(response: md::GetMetadataResponse) -> StandardMetadata {
    use ovstorage_services_protos::google::protobuf::value::Kind;
    let mut out = StandardMetadata::default();
    for (key, entry) in response.user_metadata {
        let value = match entry.value.as_ref().and_then(|v| v.kind.as_ref()) {
            Some(Kind::StringValue(s)) => Some(s.clone()),
            Some(Kind::NumberValue(n))
                if matches!(
                    key.as_str(),
                    STD_KEY_CREATED_TIMESTAMP | STD_KEY_MODIFIED_TIMESTAMP
                ) =>
            {
                Some(format_timestamp_seconds(*n))
            }
            Some(Kind::NumberValue(n)) => Some(n.to_string()),
            Some(Kind::BoolValue(b)) => Some(b.to_string()),
            _ => None,
        };
        let Some(value) = value else { continue };
        out.user_metadata.insert(key.clone(), value.clone());
        if key.as_str() == STD_KEY_MODIFIED_BY {
            out.modified_by = Some(value.clone());
        }
        // Stamp every recognized key into system_metadata too so callers
        // that want the raw values (or future keys we don't yet promote
        // to a typed field) still see them.
        if STANDARD_METADATA_KEYS.contains(&key.as_str()) {
            out.system_metadata.insert(key, value);
        }
    }
    out
}

/// Storage-core publishes timestamps as `NumberValue` (Unix seconds, possibly
/// fractional). The C++ client formats them via `system_clock::time_point`;
/// we hand back an ISO-8601 string so the SPI's `system_metadata` map (which
/// is `String → String`) carries something humans can reason about.
fn format_timestamp_seconds(seconds: f64) -> String {
    if seconds.is_finite() {
        let whole = seconds.trunc() as i64;
        let nanos = ((seconds.fract().abs() * 1_000_000_000.0).round()) as u32;
        if let Some(t) =
            std::time::UNIX_EPOCH.checked_add(std::time::Duration::new(whole.max(0) as u64, nanos))
        {
            // RFC 3339-ish with seconds resolution. No external crate
            // dep; the host doesn't parse this — it's display-only.
            let secs_since_epoch = t
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            return format!("{secs_since_epoch}");
        }
    }
    seconds.to_string()
}

/// Layer the metadata read at a committed identity over the metadata read at
/// the caller's address. The metadata service keys metadata by the URI it is
/// given, so the address carries the versionless keys and the identity the
/// keys bound to that version; on a duplicate key the identity's value wins.
/// Either side may be absent (no identity, or a service that refuses the URI).
fn layer_standard_metadata(
    address: Option<StandardMetadata>,
    identity: Option<StandardMetadata>,
) -> Option<StandardMetadata> {
    match (address, identity) {
        (None, None) => None,
        (Some(only), None) | (None, Some(only)) => Some(only),
        (Some(mut base), Some(overlay)) => {
            if overlay.modified_by.is_some() {
                base.modified_by = overlay.modified_by;
            }
            base.system_metadata.extend(overlay.system_metadata);
            base.user_metadata.extend(overlay.user_metadata);
            Some(base)
        }
    }
}

/// The identity read that layers over an address read, skipped when the
/// server issued no identity or one equal to the address itself.
async fn fetch_identity_metadata_with_transport(
    transport: &OmniverseStorageTransport,
    address: &str,
    identity: Option<&str>,
) -> Result<Option<StandardMetadata>> {
    match identity {
        Some(identity) if identity != address => {
            fetch_standard_metadata_with_transport(transport, identity, true).await
        }
        _ => Ok(None),
    }
}

/// The standard metadata read for a file whose identity is already known (a
/// list entry): the address read and the identity read run concurrently and
/// are layered with [`layer_standard_metadata`].
async fn fetch_layered_metadata_with_transport(
    transport: &OmniverseStorageTransport,
    address: &str,
    identity: Option<&str>,
) -> Result<Option<StandardMetadata>> {
    let (at_address, at_identity) = futures::try_join!(
        fetch_standard_metadata_with_transport(transport, address, true),
        fetch_identity_metadata_with_transport(transport, address, identity),
    )?;
    Ok(layer_standard_metadata(at_address, at_identity))
}

fn merge_standard_metadata_into_object(info: &mut ObjectInfo, extra: StandardMetadata) {
    if extra.modified_by.is_some() {
        info.modified_by = extra.modified_by;
    }
    if !extra.system_metadata.is_empty() {
        match info.system_metadata.as_mut() {
            Some(existing) => existing.extend(extra.system_metadata),
            None => info.system_metadata = Some(extra.system_metadata),
        }
    }
    if !extra.user_metadata.is_empty() {
        match info.user_metadata.as_mut() {
            Some(existing) => existing.extend(extra.user_metadata),
            None => info.user_metadata = Some(extra.user_metadata),
        }
    }
}

/// One address decoded from a `ListStatResponse` frame. The lookup address is
/// retained only while a caller-requested metadata fetch is pending; it is
/// released before the entry is yielded.
struct PendingListEntry {
    info: ObjectInfo,
    metadata_address: Option<String>,
    /// The entry's server-issued identity, read alongside `metadata_address`
    /// and layered over it. `None` when the entry carries no identity.
    metadata_identity: Option<String>,
    /// The caller asked for the pin and this is a file entry, the only kind
    /// that carries one.
    pin_version: bool,
}

/// Decode one size-bounded `ListStatResponse` frame in service emission order.
/// Invalid server addresses are omitted individually so one bad row cannot
/// hide valid siblings in the same frame.
fn decode_list_stat_frame(
    frame: ff::ListStatResponse,
    fetch_metadata: bool,
    versioned_address: bool,
) -> VecDeque<PendingListEntry> {
    let mut pending =
        VecDeque::with_capacity(frame.subfolder_addresses.len() + frame.entries.len());
    for sub in frame.subfolder_addresses {
        match parse_server_address(&sub.uri, "list subfolder address") {
            Ok(address) => pending.push_back(PendingListEntry {
                info: default_object_info(address, ObjectKind::Directory),
                metadata_address: None,
                metadata_identity: None,
                pin_version: false,
            }),
            Err(error) => tracing::warn!(
                target: "ovstorage::services_client",
                address = %redacted_address(&sub.uri),
                reason = %error.message(),
                "omniverse-storage-service: subfolder address is not addressable; \
                 omitted from the listing",
            ),
        }
    }
    for entry in frame.entries {
        let address = match parse_server_address(&entry.resource_address, "list resource address") {
            Ok(address) => address,
            Err(error) => {
                tracing::warn!(
                    target: "ovstorage::services_client",
                    address = %redacted_address(&entry.resource_address),
                    reason = %error.message(),
                    "omniverse-storage-service: list resource_address is not addressable; \
                     omitted from the listing",
                );
                continue;
            }
        };
        let info = entry
            .resource_info
            .as_ref()
            .map(|info| object_info_from(address.clone(), info))
            .unwrap_or_else(|| default_object_info(address, ObjectKind::File));
        let metadata_identity = fetch_metadata
            .then(|| {
                non_empty_identity(
                    entry
                        .resource_info
                        .as_ref()
                        .and_then(|info| info.resource_identity.as_ref()),
                )
                .map(str::to_owned)
            })
            .flatten();
        pending.push_back(PendingListEntry {
            info,
            metadata_address: fetch_metadata.then_some(entry.resource_address),
            metadata_identity,
            pin_version: versioned_address,
        });
    }
    pending
}

struct EnumerateVersionsStreamState {
    server_stream: tonic::Response<tonic::Streaming<ver::EnumerateVersionsResponse>>,
    pending: VecDeque<ObjectInfo>,
    cancel: Option<CancellationToken>,
    finished: bool,
}

async fn next_version_entry(
    mut state: EnumerateVersionsStreamState,
) -> Option<(Result<ObjectInfo>, EnumerateVersionsStreamState)> {
    if state.finished {
        return None;
    }
    loop {
        if state
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            state.finished = true;
            return Some((
                Err(Error::new(ErrorCode::Cancelled, "cancelled by host")),
                state,
            ));
        }
        if let Some(item) = state.pending.pop_front() {
            return Some((Ok(item), state));
        }
        let next_frame = race_cancel(state.cancel.as_ref(), async {
            read_message(&mut state.server_stream)
                .await
                .map_err(map_status)
        })
        .await;
        match next_frame {
            Ok(Some(frame)) => {
                for v in frame.items {
                    match object_info_from_version_proto(v) {
                        Ok(Some(item)) => state.pending.push_back(item),
                        Ok(None) => {}
                        Err(error) => {
                            state.finished = true;
                            return Some((Err(error), state));
                        }
                    }
                }
            }
            Ok(None) => return None,
            Err(error) => {
                state.finished = true;
                return Some((Err(error), state));
            }
        }
    }
}

struct ListStatStreamState {
    server_stream: tonic::Response<tonic::Streaming<ff::ListStatResponse>>,
    pending: VecDeque<PendingListEntry>,
    transport: OmniverseStorageTransport,
    cancel: Option<CancellationToken>,
    fetch_metadata: bool,
    versioned_address: bool,
    finished: bool,
}

async fn next_list_stat_entry(
    mut state: ListStatStreamState,
) -> Option<(Result<ObjectInfo>, ListStatStreamState)> {
    if state.finished {
        return None;
    }

    loop {
        // The open-time token governs the returned stream's whole lifetime,
        // including entries already decoded from the current response frame.
        if state
            .cancel
            .as_ref()
            .is_some_and(CancellationToken::is_cancelled)
        {
            state.finished = true;
            return Some((
                Err(Error::new(ErrorCode::Cancelled, "cancelled by host")),
                state,
            ));
        }

        if let Some(mut entry) = state.pending.pop_front() {
            // The pin rebuilds the entry's identity fields, so it lands before
            // the metadata merge that layers onto them.
            if entry.pin_version {
                let pinned = race_cancel(
                    state.cancel.as_ref(),
                    pin_version_with_transport(
                        &state.transport,
                        &mut entry.info,
                        state.fetch_metadata,
                    ),
                )
                .await;
                if let Err(error) = pinned {
                    state.finished = true;
                    return Some((Err(error), state));
                }
            }
            if let Some(address) = entry.metadata_address.take() {
                let metadata = race_cancel(
                    state.cancel.as_ref(),
                    fetch_layered_metadata_with_transport(
                        &state.transport,
                        &address,
                        entry.metadata_identity.as_deref(),
                    ),
                )
                .await;
                match metadata {
                    Ok(Some(extra)) => merge_standard_metadata_into_object(&mut entry.info, extra),
                    Ok(None) => {}
                    Err(error) => {
                        state.finished = true;
                        return Some((Err(error), state));
                    }
                }
            }
            return Some((Ok(entry.info), state));
        }

        let next_frame = race_cancel(state.cancel.as_ref(), async {
            read_message(&mut state.server_stream)
                .await
                .map_err(map_status)
        })
        .await;
        match next_frame {
            Ok(Some(frame)) => {
                state.pending =
                    decode_list_stat_frame(frame, state.fetch_metadata, state.versioned_address);
            }
            Ok(None) => return None,
            Err(error) => {
                state.finished = true;
                return Some((Err(error), state));
            }
        }
    }
}

/// Probe folder existence through ListStat. The wire has no limit, so the bound
/// is the first frame only; the stream is then dropped. NOT_FOUND can arrive on
/// the open call or the first message, and both are mapped. An existing empty
/// folder lists OK and empty (storage-core keeps its `x/` marker); a missing
/// folder returns NOT_FOUND.
async fn probe_folder_with_transport(
    transport: &OmniverseStorageTransport,
    folder: &Url,
) -> Result<()> {
    let mut client = transport.filefolder_client().await?;
    let mut stream = client
        .list_stat(ff::ListStatRequest {
            folder: Some(ff::FolderAddress {
                uri: folder.to_string(),
            }),
        })
        .await
        .map_err(map_status)?;
    let _ = read_message(&mut stream).await.map_err(map_status)?;
    Ok(())
}

async fn fetch_standard_metadata_with_transport(
    transport: &OmniverseStorageTransport,
    address: &str,
    ignore_invalid_argument: bool,
) -> Result<Option<StandardMetadata>> {
    let mut client = transport.metadata_client().await?;
    let response = match client
        .get_metadata(md::GetMetadataRequest {
            uri: address.to_string(),
            // Empty key list asks the service for all user metadata.
            // `parse_standard_metadata` also promotes the known
            // service-stamped keys into system_metadata/modified_by.
            user_metadata_keys: Vec::new(),
        })
        .await
    {
        Ok(resp) => resp,
        Err(status)
            if status.code() == tonic::Code::Unimplemented
                || (ignore_invalid_argument && status.code() == tonic::Code::InvalidArgument) =>
        {
            // The storage service returns InvalidArgument ("resource uri is
            // not supported") for endpoints with no metadata backend.
            // Stat/List already established that the address is valid, so
            // this follow-up refusal means no additional metadata here.
            tracing::debug!(
                code = %status.code(),
                message = %status.message(),
                "omniverse-storage-service: standard metadata is unavailable"
            );
            return Ok(None);
        }
        Err(status) => return Err(map_status(status)),
    };
    Ok(Some(parse_standard_metadata(response.into_inner())))
}

/// The version selected from `EnumerateVersions` for an object pin.
enum VersionLookup {
    /// The selected version, at the service's own address for it.
    Selected { pin: Url, item: ver::VersionInfo },
    /// The service refuses to enumerate the address, its answer when the
    /// address already names one version; the address is its own pin.
    AddressIsVersion,
    /// No versions, or no version matching the observed identity.
    NoMatch,
}

/// Select the observed `identity`, or the newest version when none is given.
///
/// The Omniverse Storage Service spells version addresses opaquely, so the pin
/// is the `resource_address` `EnumerateVersions` returns, verbatim; nothing is
/// synthesized from a query key. The service answers `InvalidArgument` when
/// asked to enumerate a version address, the same reading `get_latest_version`
/// applies to that refusal. Any other failure propagates: a caller who paid
/// for the pin is told when it could not be produced.
async fn version_with_transport(
    transport: &OmniverseStorageTransport,
    address: &Url,
    identity: Option<&str>,
) -> Result<VersionLookup> {
    let mut client = transport.versioning_client().await?;
    let enumerate = client
        .enumerate_versions(ver::EnumerateVersionsRequest {
            resource_address: address.to_string(),
        })
        .await
        .map_err(map_status);
    let mut stream = match enumerate {
        Ok(response) => response,
        Err(err) if err.code() == ErrorCode::InvalidArgument => {
            return Ok(VersionLookup::AddressIsVersion);
        }
        Err(err) => return Err(err),
    };
    let mut picker = LatestVersionPicker::new();
    while let Some(mut frame) = read_message(&mut stream).await.map_err(map_status)? {
        if let Some(identity) = identity {
            frame.items.retain(|item| {
                non_empty_identity(
                    item.resource_info
                        .as_ref()
                        .and_then(|info| info.resource_identity.as_ref()),
                ) == Some(identity)
            });
        }
        if picker.observe_frame(frame)? {
            break;
        }
    }
    match picker.into_selected() {
        Ok((pin, item)) => Ok(VersionLookup::Selected { pin, item }),
        // `parse_server_address` never answers `NotFound`, so this is the
        // picker's own "no matching versions" rather than a refused address.
        Err(err) if err.code() == ErrorCode::NotFound => Ok(VersionLookup::NoMatch),
        Err(err) => Err(err),
    }
}

/// Pin `info` to its observed identity when metadata is bound to it, or to
/// the newest version otherwise. A write can land between Stat/ListStat and
/// EnumerateVersions: selecting a different identity would pair its facts and
/// pin with the observed identity's metadata. If that identity is not in the
/// version stream, keep the observed facts without a pin. With no identity,
/// metadata is address-only and the latest version's facts can be used.
async fn pin_version_with_transport(
    transport: &OmniverseStorageTransport,
    info: &mut ObjectInfo,
    preserve_identity: bool,
) -> Result<()> {
    let identity = preserve_identity.then_some(info.etag.as_deref()).flatten();
    match version_with_transport(transport, &info.address, identity).await? {
        VersionLookup::Selected { pin, item } => describe_pinned_version(info, pin, &item),
        VersionLookup::AddressIsVersion => info.versioned_address = Some(info.address.clone()),
        VersionLookup::NoMatch => info.versioned_address = None,
    }
    Ok(())
}

/// Translate a `google.protobuf.Value` ACL list into a granted-op set.
/// Unknown permission tokens are ignored (logged at trace level by the
/// C++ provider too). Bad shapes (not a list, or a list of non-strings)
/// fall through to `AccessOps::default()` — granting nothing — which the
/// caller composes with the requested ops to produce a fail-closed
/// decision.
fn parse_acl_grants(value: &md::UserMetadataValue) -> AccessOps {
    use ovstorage_services_protos::google::protobuf::value::Kind;
    let mut grants = AccessOps::default();
    let list = match value.value.as_ref().and_then(|v| v.kind.as_ref()) {
        Some(Kind::ListValue(list)) => list,
        _ => return grants,
    };
    for item in &list.values {
        let permission = match item.kind.as_ref() {
            Some(Kind::StringValue(s)) => s.as_str(),
            _ => continue,
        };
        match permission {
            "read" => grants.read = true,
            "write" => {
                grants.write = true;
                grants.update_metadata = true;
            }
            "admin" => grants.delete = true,
            _ => {
                tracing::trace!(
                    target: "ovstorage.omniverse_storage_service.access",
                    permission,
                    "omniverse-storage-service: unknown ACL permission token",
                );
            }
        }
    }
    grants
}

pub struct OmniverseStorageBackend {
    /// The connection's configured service URL, as typed: a discovery root, or
    /// a `grpc://` / `grpcs://` direct endpoint. Identity and diagnostics only.
    service_locator: String,
    capabilities: Capabilities,
    transport: OmniverseStorageTransport,
    /// This connection's live folder watches, so every `watch_directory` on one
    /// folder shares one server stream.
    watch_hub: WatchHub,
}

impl OmniverseStorageBackend {
    pub fn new(
        service_locator: String,
        capabilities: Capabilities,
        transport: OmniverseStorageTransport,
    ) -> Self {
        Self {
            service_locator,
            capabilities,
            transport,
            watch_hub: WatchHub::default(),
        }
    }

    /// The capabilities of one root: the connection's own, refined by the
    /// root's folder mode and optimistic-locking support. The two probes run
    /// together, each under its own setup deadline. A probe the service
    /// refuses or does not answer in time leaves that part of the defaults.
    pub async fn capabilities_for_root(
        &self,
        address: &Url,
        visibility: AddressVisibility,
    ) -> Capabilities {
        self.capabilities_for_roots(&[(address.clone(), visibility)])
            .await
            .pop()
            .unwrap_or_else(|| self.capabilities.clone())
    }

    /// [`Self::capabilities_for_root`] for every root, in the order given.
    ///
    /// Each probe kind is scheduled on its own, at most
    /// [`ROOT_PROBE_CONCURRENCY`] roots at a time on the connection (a limit
    /// every discovery on it shares), and a root's slot is freed
    /// as soon as its probe finishes, whatever the listing order. So the time
    /// this takes does not grow with the root count until there are more roots
    /// than that, a root whose probe stalls holds up no other root, and the
    /// two probe kinds' stalls overlap rather than add up. Every root is
    /// probed: one root's stall says nothing about another root's answer.
    pub async fn capabilities_for_roots(
        &self,
        roots: &[(Url, AddressVisibility)],
    ) -> Vec<Capabilities> {
        // Owned items: a closure over borrowed items is not general enough
        // for the `Send` futures the layer's async trait methods return.
        let folder_modes = futures::stream::iter(roots.iter().cloned().enumerate())
            .map(|(index, (address, visibility))| async move {
                let mode = self.probe_folder_mode(&address, visibility).await;
                (index, mode)
            })
            .buffer_unordered(ROOT_PROBE_CONCURRENCY)
            .collect::<Vec<_>>();
        let optimistic_locking = futures::stream::iter(roots.iter().cloned().enumerate())
            .map(|(index, (address, _))| async move {
                let support = self.probe_optimistic_locking(&address).await;
                (index, support)
            })
            .buffer_unordered(ROOT_PROBE_CONCURRENCY)
            .collect::<Vec<_>>();
        let (folder_modes, optimistic_locking) = tokio::join!(folder_modes, optimistic_locking);
        let mut folder_mode_by_root = vec![None; roots.len()];
        for (index, mode) in folder_modes {
            folder_mode_by_root[index] = mode;
        }
        let mut optimistic_locking_by_root = vec![None; roots.len()];
        for (index, support) in optimistic_locking {
            optimistic_locking_by_root[index] = support;
        }
        folder_mode_by_root
            .into_iter()
            .zip(optimistic_locking_by_root)
            .map(|(folder_mode, optimistic_locking)| {
                self.refined_capabilities(folder_mode, optimistic_locking)
            })
            .collect()
    }

    /// The connection's capabilities refined by one root's probe answers.
    fn refined_capabilities(
        &self,
        folder_mode: Option<ff::FolderMode>,
        optimistic_locking: Option<fo::GetOptimisticLockingSupportResponse>,
    ) -> Capabilities {
        let mut capabilities = self.capabilities.clone();
        match folder_mode {
            Some(ff::FolderMode::Native) => {
                capabilities.has_real_directories = true;
                capabilities.supports_create_directory = true;
                capabilities.supports_delete_directory = true;
            }
            Some(ff::FolderMode::Hybrid) => {
                capabilities.has_real_directories = false;
                capabilities.supports_create_directory = true;
                capabilities.supports_delete_directory = true;
            }
            Some(ff::FolderMode::NoEmpty) => {
                capabilities.has_real_directories = false;
                capabilities.supports_create_directory = false;
                capabilities.supports_delete_directory = false;
            }
            Some(ff::FolderMode::Unspecified) | None => {}
        }
        if let Some(support) = optimistic_locking {
            capabilities.supports_if_match_write = support.supports_write;
            capabilities.supports_if_match_delete = support.supports_delete;
        }
        capabilities
    }

    /// List the connection's roots and probe each one's capabilities: the
    /// shared discovery of connection bring-up, rediscovery after an
    /// authenticated transition, and the address-roots watcher. Each phase
    /// reports its duration and outcome at debug level ([`PhaseTimer`]).
    ///
    /// `listed` is the address space when the caller already holds one listed
    /// with the bearer the connection presents: a connection add passes the
    /// listing its credential validation made
    /// ([`crate::transport::OmniverseStorageTransport::take_seeded_discovery`]).
    /// With `None` the service is asked.
    pub(crate) async fn discover_root_capabilities(
        &self,
        listed: Option<Vec<(Url, AddressVisibility)>>,
    ) -> Result<Vec<(Url, AddressVisibility, Capabilities)>> {
        let scope = redacted_address(&self.service_locator).to_string();
        let mut listing = PhaseTimer::start("listing", scope.clone());
        listing.reused(listed.is_some());
        let roots = match listed {
            Some(roots) => Ok(roots),
            None => crate::factory::discover_address_space(&self.transport).await,
        };
        if let Ok(roots) = &roots {
            listing.roots(roots.len());
        }
        let roots = listing.finish(roots)?;
        let mut probing = PhaseTimer::start("probes", scope);
        probing.roots(roots.len());
        let capabilities = probing.finish(Ok(self.capabilities_for_roots(&roots).await))?;
        Ok(roots
            .into_iter()
            .zip(capabilities)
            .map(|((address, visibility), capabilities)| (address, visibility, capabilities))
            .collect())
    }

    /// The root's folder mode, or `None` when the service does not report one.
    async fn probe_folder_mode(
        &self,
        address: &Url,
        visibility: AddressVisibility,
    ) -> Option<ff::FolderMode> {
        let request = ff::GetFolderModeRequest {
            folder: Some(ff::FolderAddress {
                uri: address.to_string(),
            }),
        };
        // The connection's slot is held for the whole call, retry included;
        // waiting for it is not part of the call's deadline.
        let _slot = self.transport.probe_slots().folder_mode.acquire().await;
        let answer = with_setup_deadline("GetFolderMode", || {
            let request = request.clone();
            async move {
                let mut client = self.transport.filefolder_client().await.ok()?;
                Some(client.get_folder_mode(request).await)
            }
        })
        .await
        .unwrap_or_else(|expired| Some(Err(tonic::Status::deadline_exceeded(expired.message()))))?;
        let response = match answer {
            Ok(response) => response.into_inner(),
            Err(status) if status.code() == tonic::Code::Unimplemented => return None,
            Err(status)
                if status.code() == tonic::Code::PermissionDenied
                    && visibility == AddressVisibility::Hidden =>
            {
                // A hidden routing root need not be browsable by this account.
                tracing::debug!(
                    target: "ovstorage.omniverse_storage_service.backend",
                    plugin = "omniverse-storage-service",
                    address = %RedactedUrl(address),
                    error = %status,
                    "omniverse-storage-service: GetFolderMode denied; using default directory capabilities",
                );
                return None;
            }
            Err(status) => {
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.backend",
                    plugin = "omniverse-storage-service",
                    address = %RedactedUrl(address),
                    error = %status,
                    "omniverse-storage-service: GetFolderMode failed; using default directory capabilities",
                );
                return None;
            }
        };
        Some(ff::FolderMode::try_from(response.folder_mode).unwrap_or(ff::FolderMode::Unspecified))
    }

    /// The root's optimistic-locking support, or `None` when the service does
    /// not report it.
    async fn probe_optimistic_locking(
        &self,
        address: &Url,
    ) -> Option<fo::GetOptimisticLockingSupportResponse> {
        let request = fo::GetOptimisticLockingSupportRequest {
            resource_address: address.to_string(),
        };
        let _slot = self
            .transport
            .probe_slots()
            .optimistic_locking
            .acquire()
            .await;
        let answer = with_setup_deadline("GetOptimisticLockingSupport", || {
            let request = request.clone();
            async move {
                let mut client = self.transport.fileobject_client().await.ok()?;
                Some(client.get_optimistic_locking_support(request).await)
            }
        })
        .await
        .unwrap_or_else(|expired| Some(Err(tonic::Status::deadline_exceeded(expired.message()))))?;
        match answer {
            Ok(response) => Some(response.into_inner()),
            Err(status) if status.code() == tonic::Code::Unimplemented => None,
            Err(status) => {
                tracing::warn!(
                    target: "ovstorage.omniverse_storage_service.backend",
                    plugin = "omniverse-storage-service",
                    address = %RedactedUrl(address),
                    error = %status,
                    "omniverse-storage-service: GetOptimisticLockingSupport failed; using default precondition capabilities",
                );
                None
            }
        }
    }

    pub fn transport(&self) -> &OmniverseStorageTransport {
        &self.transport
    }
}

// Backend operations called directly by the crate's Layer in `layer.rs`.
impl OmniverseStorageBackend {
    /// Probe trailing-slash addresses as folders directly; otherwise try Stat
    /// first and probe the folder only on NOT_FOUND. A NotFound, Unsupported,
    /// or InvalidArgument probe preserves the original Stat NotFound; other
    /// probe errors, including denied or unavailable, propagate.
    pub async fn stat(
        &self,
        target: ResolvedTarget,
        opts: StatOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.stat",
            op = "stat",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            if ovstorage_plugin::address::is_directory(&target.resolved_address) {
                return self.stat_folder(&target, &opts).await;
            }
            // Fetch requested metadata alongside Stat, then read the identity Stat returns.
            let fetch_metadata = wants_standard_metadata(opts.fields);
            let address_metadata = async {
                if fetch_metadata {
                    self.fetch_standard_metadata_by_address(target.resolved_address.as_str(), true)
                        .await
                } else {
                    Ok(None)
                }
            };
            let stat_call = async {
                let mut client = self.transport.fileobject_client().await?;
                Ok::<_, Error>(
                    client
                        .stat(fo::StatRequest {
                            resource_address: target.resolved_address.to_string(),
                        })
                        .await,
                )
            };
            let (stat_response, address_metadata) =
                futures::join!(stat_call, with_pushback_scope(address_metadata));
            let response = match stat_response? {
                Ok(response) => response,
                Err(status) if status.code() == tonic::Code::NotFound => {
                    let not_found = map_status(status);
                    return match self.stat_folder(&target, &opts).await {
                        Ok(info) => Ok(info),
                        Err(error)
                            if matches!(
                                error.code(),
                                ErrorCode::NotFound
                                    | ErrorCode::Unsupported
                                    | ErrorCode::InvalidArgument
                            ) =>
                        {
                            Err(not_found)
                        }
                        Err(error) => Err(error),
                    };
                }
                Err(status) => return Err(map_status(status)),
            };
            let info = require_field(response.into_inner().resource_info, "stat.resource_info")?;
            let mut object_info = object_info_from(target.resolved_address.clone(), &info);
            // `Stat` carries no version id, so the pin costs one
            // `EnumerateVersions` stream and is fetched only when asked for.
            // It rebuilds the identity fields, so it lands before the metadata
            // merge that layers onto them.
            if opts.versioned_address {
                self.pin_version(&mut object_info, fetch_metadata).await?;
            }
            if fetch_metadata {
                let address_metadata = propagate_pushback(address_metadata)?;
                let identity_metadata = fetch_identity_metadata_with_transport(
                    &self.transport,
                    target.resolved_address.as_str(),
                    non_empty_identity(info.resource_identity.as_ref()),
                )
                .await?;
                if let Some(extra) = layer_standard_metadata(address_metadata, identity_metadata) {
                    merge_standard_metadata_into_object(&mut object_info, extra);
                }
            }
            Ok(object_info)
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn read(
        &self,
        target: ResolvedTarget,
        opts: ReadOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        require_etag_only_if_match(opts.if_match.as_deref())?;
        let span = tracing::debug_span!(
            "omniverse_storage_service.read",
            op = "read",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.fileobject_client().await?;
            // Read(identity) selects retained bytes; ReadFromAddress observes the current version.
            // The pin is compared as soon as the first frame names that version.
            let (mut info, body) =
                fetch_read_from_address(&mut client, &target, opts.if_match.as_deref())
                    .await
                    .map_err(|error| {
                        // A refusal that already carries the current identity stays as it is.
                        if opts.if_match.is_some()
                            && error.context().is_none()
                            && matches!(
                                error.code(),
                                ErrorCode::NotFound | ErrorCode::PreconditionFailed
                            )
                        {
                            Error::new(
                                ErrorCode::PreconditionFailed,
                                "read precondition target is unavailable",
                            )
                            .with_context(ErrorContext::Identity { new_etag: None })
                        } else {
                            error
                        }
                    })?;
            let (object_info, body) = if matches!(body, ReadBody::Redirect(_))
                && let Some(identity) = info.etag.as_deref()
            {
                // An identity-bound redirect preserves the version observed before an overwrite.
                match fetch_read_by_identity(&mut client, &target, identity).await {
                    Ok(pinned) => pinned,
                    Err(error) if opts.if_match.is_none()
                        && error.code() == ErrorCode::PreconditionFailed => {
                        // An address fallback cannot declare the discarded version's validator.
                        info.etag = None;
                        info.etag_strength = EtagStrength::Unspecified;
                        (info, body)
                    }
                    Err(error) => return Err(error),
                }
            } else {
                (info, body)
            };
            // Apply opts.range on the body. For Chunks we slice the
            // bytes the plugin is producing (servers only inline-stream
            // small objects). For Redirect we return the redirect
            // unchanged — the host injects the Range header in
            // `redirect.rs` so every plugin returning ReadResult::Redirect
            // benefits without re-implementing.
            match body {
                ReadBody::Empty => {
                    if let Some(range) = opts.range.as_ref() {
                        // start>0 against a zero-byte object is out of bounds.
                        if range.start > 0 {
                            return Err(Error::new(
                                ErrorCode::InvalidArgument,
                                format!(
                                    "omniverse-storage-service: range start {} beyond object size 0",
                                    range.start,
                                ),
                            ));
                        }
                    }
                    let empty: Pin<
                        Box<dyn Stream<Item = ovstorage_plugin::Result<Bytes>> + Send>,
                    > = Box::pin(futures::stream::empty());
                    Ok(ReadResult::Stream {
                        stream: empty,
                        info: object_info,
                    })
                }
                ReadBody::Chunks(mut stream) => {
                    if let Some(range) = opts.range.as_ref() {
                        // Buffer-then-slice. Bounded waste: the server only
                        // chooses inline streaming for small objects.
                        let mut buf: Vec<u8> = Vec::new();
                        while let Some(chunk) = stream.next().await {
                            buf.extend_from_slice(&chunk?);
                        }
                        // Validate range BEFORE slicing — otherwise an
                        // inverted (end < start) or out-of-bounds range
                        // would panic the slice and abort under the
                        // workspace's panic policy.
                        if let Some(end) = range.end_inclusive
                            && end < range.start
                        {
                            return Err(Error::new(
                                ErrorCode::InvalidArgument,
                                format!(
                                    "omniverse-storage-service: range end_inclusive {} is less than start {}",
                                    end, range.start,
                                ),
                            ));
                        }
                        let start = range.start as usize;
                        if start > buf.len() {
                            return Err(Error::new(
                                ErrorCode::InvalidArgument,
                                format!(
                                    "omniverse-storage-service: range start {} beyond object size {}",
                                    range.start,
                                    buf.len(),
                                ),
                            ));
                        }
                        let end_exclusive = range
                            .end_inclusive
                            .map(|e| (e as usize).saturating_add(1).min(buf.len()))
                            .unwrap_or(buf.len());
                        debug_assert!(
                            end_exclusive >= start,
                            "end_exclusive >= start should be guaranteed by the inverted-range check above",
                        );
                        let slice = buf[start..end_exclusive].to_vec();
                        Ok(ReadResult::Bytes {
                            bytes: slice,
                            info: object_info,
                        })
                    } else {
                        Ok(ReadResult::Stream {
                            stream,
                            info: object_info,
                        })
                    }
                }
                ReadBody::Redirect(redirect) => {
                    Ok(ReadResult::Redirect(build_read_redirect(
                        redirect,
                        object_info.etag.clone(),
                        self.transport.product_token(),
                    )))
                }
            }
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn write(
        &self,
        target: ResolvedTarget,
        bytes: Vec<u8>,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.write",
            op = "write",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let body = Body::Bytes(bytes);
            self.send_inline_write(target, body, opts).await
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn write_stream(
        &self,
        target: ResolvedTarget,
        body: BodyStream,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.write",
            op = "write",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            self.send_inline_write(target, Body::Stream(body), opts)
                .await
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn write_redirect(
        &self,
        target: ResolvedTarget,
        opts: WriteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.write",
            op = "write",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            self.start_write_redirect(target, opts).await
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn continue_write(
        &self,
        target: ResolvedTarget,
        redirects: WriteRedirectBatch,
        results: RedirectResultBatch,
        attested_modified_by: Option<&str>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.write",
            op = "write",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            self.finalize_write_redirect(target, redirects, results, attested_modified_by)
                .await
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn delete(
        &self,
        target: ResolvedTarget,
        opts: DeleteOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        require_etag_only_if_match(opts.if_match.as_deref())?;
        let span = tracing::debug_span!(
            "omniverse_storage_service.delete",
            op = "delete",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.fileobject_client().await?;
            let previous_version = resource_identity_from(&opts.if_match);
            // delete is idempotent: a missing target is success (NotFound from server is mapped to Ok).
            match client
                .delete(fo::DeleteRequest {
                    resource_address: target.resolved_address.to_string(),
                    previous_version,
                })
                .await
            {
                Ok(_) => Ok(()),
                Err(status) => {
                    let err = map_status(status);
                    if err.code() == ErrorCode::NotFound {
                        Ok(())
                    } else {
                        Err(err)
                    }
                }
            }
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn list(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<ObjectInfo>> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.list",
            op = "list",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&prefix.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        // Capability `supports_recursive_list = false` (factory.rs).
        // The OvCS ListStat RPC only enumerates the immediate level,
        // so silently dropping `opts.recursive = true` would hand
        // callers a partial subtree as if it were the full result.
        // Refuse instead.
        if opts.recursive {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: recursive list is not supported by this backend \
                 (Capabilities.supports_recursive_list = false)",
            ));
        }
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.filefolder_client().await?;
            let mut stream = client
                .list_stat(ff::ListStatRequest {
                    folder: Some(ff::FolderAddress {
                        uri: prefix.resolved_address.to_string(),
                    }),
                })
                .await
                .map_err(map_status)?
                .into_inner();
            let mut items = Vec::new();
            let fetch_metadata = wants_standard_metadata(opts.fields);
            let mut metadata_targets: Vec<(usize, String, Option<String>)> = Vec::new();
            let mut version_targets: Vec<usize> = Vec::new();
            while let Some(frame) = stream.message().await.map_err(map_status)? {
                // An entry whose address does not survive canonicalization is
                // dropped with a `warn!`, not propagated. That is a property of
                // the one entry, and failing the page would hide every valid
                // sibling with it — the policy the object backends state for
                // the same case. `get_latest_version` is the opposite and
                // deliberately so: it has one answer, so an unusable winner
                // there is an error rather than an older version.
                for sub in frame.subfolder_addresses {
                    match parse_server_address(&sub.uri, "list subfolder address") {
                        Ok(address) => {
                            items.push(default_object_info(address, ObjectKind::Directory))
                        }
                        Err(error) => tracing::warn!(
                            target: "ovstorage::services_client",
                            address = %redacted_address(&sub.uri),
                            reason = %error.message(),
                            "omniverse-storage-service: subfolder address is not addressable; \
                             omitted from the listing",
                        ),
                    }
                }
                for entry in frame.entries {
                    let address = match parse_server_address(
                        &entry.resource_address,
                        "list resource address",
                    ) {
                        Ok(address) => address,
                        Err(error) => {
                            tracing::warn!(
                                target: "ovstorage::services_client",
                                address = %redacted_address(&entry.resource_address),
                                reason = %error.message(),
                                "omniverse-storage-service: list resource_address is not \
                                 addressable; omitted from the listing",
                            );
                            continue;
                        }
                    };
                    let info = entry
                        .resource_info
                        .as_ref()
                        .map(|info| object_info_from(address.clone(), info))
                        .unwrap_or_else(|| default_object_info(address.clone(), ObjectKind::File));
                    // Indexed against the item this pushes, so a dropped entry
                    // cannot shift a later entry's metadata onto its neighbour.
                    if fetch_metadata {
                        let identity = non_empty_identity(
                            entry
                                .resource_info
                                .as_ref()
                                .and_then(|info| info.resource_identity.as_ref()),
                        )
                        .map(str::to_owned);
                        metadata_targets.push((
                            items.len(),
                            entry.resource_address.clone(),
                            identity,
                        ));
                    }
                    if opts.versioned_address {
                        version_targets.push(items.len());
                    }
                    items.push(info);
                }
            }
            // `ListStat` entries carry no version id, so each file entry costs
            // one `EnumerateVersions` stream when the caller asks for the pin.
            // A failed lookup fails the page, the policy the metadata fetch
            // below follows; subfolders are never looked up. The pin rebuilds
            // an entry's identity fields, so it lands before the metadata merge
            // that layers onto them.
            for idx in version_targets {
                self.pin_version(&mut items[idx], fetch_metadata).await?;
            }
            for (idx, address, identity) in metadata_targets {
                if let Some(extra) = fetch_layered_metadata_with_transport(
                    &self.transport,
                    &address,
                    identity.as_deref(),
                )
                .await?
                {
                    merge_standard_metadata_into_object(&mut items[idx], extra);
                }
            }
            Ok(items)
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    /// Open the Storage API `ListStat` server stream and decode one response
    /// frame at a time. Pulling an entry drains only the current frame; another
    /// frame is requested only after its entries have been yielded.
    pub async fn list_stream(
        &self,
        prefix: ResolvedTarget,
        opts: ListOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.list_stream",
            op = "list_stream",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&prefix.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        if opts.recursive {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: recursive list is not supported by this backend \
                 (Capabilities.supports_recursive_list = false)",
            ));
        }
        let transport = self.transport.clone();
        let stream_transport = transport.clone();
        let stream_cancel = cancel.clone();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = transport.filefolder_client().await?;
            let server_stream = client
                .list_stat(ff::ListStatRequest {
                    folder: Some(ff::FolderAddress {
                        uri: prefix.resolved_address.to_string(),
                    }),
                })
                .await
                .map_err(map_status)?;
            let state = ListStatStreamState {
                server_stream,
                pending: VecDeque::new(),
                transport: stream_transport,
                cancel: stream_cancel,
                fetch_metadata: wants_standard_metadata(opts.fields),
                versioned_address: opts.versioned_address,
                finished: false,
            };
            Ok(Box::pin(futures::stream::unfold(state, next_list_stat_entry)) as ListStream)
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    /// Open the Storage API `EnumerateVersions` server stream and decode one
    /// response frame at a time. Pulling an entry drains only the current
    /// frame; another frame is requested only after its entries have been
    /// yielded. The wire has no paging knobs, so none cross this surface.
    pub async fn list_versions(
        &self,
        target: ResolvedTarget,
        opts: ListVersionsOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let ListVersionsOptions {} = opts;
        let span = tracing::debug_span!(
            "omniverse_storage_service.list_versions",
            op = "list_versions",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let stream_cancel = cancel.clone();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.versioning_client().await?;
            let server_stream = client
                .enumerate_versions(ver::EnumerateVersionsRequest {
                    resource_address: target.resolved_address.to_string(),
                })
                .await
                .map_err(|status| {
                    if status.code() == tonic::Code::InvalidArgument {
                        Error::new(
                            ErrorCode::Unsupported,
                            "omniverse-storage-service: cannot list all versions from this address; \
                             the service rejected it as invalid for EnumerateVersions. \
                             Pass the unversioned resource address instead of a version resource address.",
                        )
                    } else {
                        map_status(status)
                    }
                })?;
            let state = EnumerateVersionsStreamState {
                server_stream,
                pending: VecDeque::new(),
                cancel: stream_cancel,
                finished: false,
            };
            Ok(Box::pin(futures::stream::unfold(state, next_version_entry)) as ListStream)
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn get_latest_version(
        &self,
        target: ResolvedTarget,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.get_latest_version",
            op = "get_latest_version",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.versioning_client().await?;
            let enumerate = client
                .enumerate_versions(ver::EnumerateVersionsRequest {
                    resource_address: target.resolved_address.to_string(),
                })
                .await
                .map_err(map_status);
            let mut stream = match enumerate {
                Ok(response) => response,
                Err(err) if err.code() == ErrorCode::InvalidArgument => {
                    // Omniverse Storage Service resource addresses are opaque. A version address
                    // returned by EnumerateVersions is valid for Stat/Read,
                    // but the service rejects it as an input to
                    // EnumerateVersions. Preserve that exact address instead
                    // of trying to recognize a backend-specific URL shape.
                    let mut client = self.transport.fileobject_client().await?;
                    let response = client
                        .stat(fo::StatRequest {
                            resource_address: target.resolved_address.to_string(),
                        })
                        .await
                        .map_err(map_status)?;
                    let info =
                        require_field(response.into_inner().resource_info, "stat.resource_info")?;
                    let mut latest = object_info_from(target.resolved_address.clone(), &info);
                    latest.versioned_address = Some(target.resolved_address.clone());
                    return Ok(latest);
                }
                Err(err) => return Err(err),
            };
            let mut picker = LatestVersionPicker::new();
            while let Some(frame) = read_message(&mut stream).await.map_err(map_status)? {
                if picker.observe_frame(frame)? {
                    break;
                }
            }
            picker.finish()
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn create_directory(
        &self,
        target: ResolvedTarget,
        _opts: CreateDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.create_directory",
            op = "create_directory",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.filefolder_client().await?;
            client
                .create_folder(ff::CreateFolderRequest {
                    folder: Some(ff::FolderAddress {
                        uri: target.resolved_address.to_string(),
                    }),
                })
                .await
                .map_err(map_status)?;
            Ok(BackendItemInfo {
                kind: ObjectKind::Directory,
                ..Default::default()
            })
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn delete_directory(
        &self,
        target: ResolvedTarget,
        _opts: DeleteDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.delete_directory",
            op = "delete_directory",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.filefolder_client().await?;
            // delete_directory is idempotent: a missing target is success.
            match client
                .delete_folder(ff::DeleteFolderRequest {
                    folder: Some(ff::FolderAddress {
                        uri: target.resolved_address.to_string(),
                    }),
                })
                .await
            {
                Ok(_) => Ok(()),
                Err(status) => {
                    let err = map_status(status);
                    if err.code() == ErrorCode::NotFound {
                        Ok(())
                    } else {
                        Err(err)
                    }
                }
            }
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn copy(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: CopyOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        require_etag_only_if_match(opts.if_source.as_deref())?;
        // The Storage API wire has no "fail if destination exists" primitive —
        // CopyRequest.previous_version is a compare-and-swap on the
        // destination's current identity, not an absence assertion.
        // Silently ignoring `IfDestExists::Fail` would clobber an
        // existing object; refuse loudly instead (matches the
        // `supports_no_overwrite_write = false` capability).
        if matches!(opts.if_dest, IfDestExists::Fail) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: copy with if_dest=Fail is not supported by this backend \
                 (Storage API wire has no fail-if-exists primitive; \
                 Capabilities.supports_no_overwrite_write = false)",
            ));
        }
        let span = tracing::debug_span!(
            "omniverse_storage_service.copy",
            op = "copy",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&src.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.fileobject_client().await?;
            // CopyRequest.source_resource_identity is required by the Storage API
            // wire. With an explicit source etag, use it directly as the
            // opaque ResourceIdentity/precondition token. Without one, Stat
            // the current source head to obtain the identity the RPC requires.
            let source_resource_identity = if let Some(etag) = opts.if_source.as_ref() {
                fo::ResourceIdentity {
                    encoded_identity: etag.clone(),
                }
            } else {
                let stat = client
                    .stat(fo::StatRequest {
                        resource_address: src.resolved_address.to_string(),
                    })
                    .await
                    .map_err(map_status)?;
                let stat_info =
                    require_field(stat.into_inner().resource_info, "stat.resource_info")?;
                require_field(
                    stat_info.resource_identity,
                    "stat.resource_info.resource_identity",
                )?
            };
            // Destination-side precondition: `MatchEtag` becomes a
            // compare-and-swap on `previous_version`. `Overwrite`
            // leaves the field unset. (`Fail` was rejected above.)
            let previous_version = match &opts.if_dest {
                IfDestExists::MatchEtag(etag) => resource_identity_from(&Some(etag.clone())),
                IfDestExists::Overwrite | IfDestExists::Fail => None,
            };
            let response = client
                .copy(fo::CopyRequest {
                    source_resource_identity: Some(source_resource_identity),
                    destination_resource_address: dest.resolved_address.to_string(),
                    previous_version,
                })
                .await
                .map_err(|status| {
                    // A refused caller-supplied source identity is a precondition failure.
                    if opts.if_source.is_some() {
                        map_identity_precondition_status(status, &src.resolved_address, "copy")
                    } else {
                        map_status(status)
                    }
                })?;
            let resource_identity = response.into_inner().resource_identity;
            let dest_address = dest.resolved_address;
            let metadata_uri = committed_metadata_uri(&dest_address, resource_identity.as_ref());
            self.stash_message(metadata_uri, opts.message.as_deref())
                .await;
            let etag = non_empty_identity(resource_identity.as_ref()).map(str::to_owned);
            let etag_strength = etag_strength(etag.as_deref());
            Ok(WriteStep::Done(WriteResult {
                info: ObjectInfo {
                    etag_strength,
                    address: dest_address,
                    kind: ObjectKind::File,
                    etag,
                    version: None,
                    size: None,
                    mtime: None,
                    checksums: ChecksumSet::default(),
                    effective_permissions: None,
                    system_metadata: None,
                    user_metadata: None,
                    modified_by: None,
                    versioned_address: None,
                },
            }))
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn rename(
        &self,
        src: ResolvedTarget,
        dest: ResolvedTarget,
        opts: RenameOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        require_etag_only_if_match(opts.if_source.as_deref())?;
        // The Storage API wire has no "fail if destination exists" primitive
        // for Move: MoveRequest.destination_previous_version is a
        // compare-and-swap on an existing identity, not an absence
        // assertion. Silently ignoring `IfDestExists::Fail` would
        // clobber an existing object; refuse loudly.
        if matches!(opts.if_dest, IfDestExists::Fail) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: rename with if_dest=Fail is not supported by this backend \
                 (Storage API wire has no fail-if-exists primitive; \
                 Capabilities.supports_no_overwrite_write = false)",
            ));
        }
        let span = tracing::debug_span!(
            "omniverse_storage_service.rename",
            op = "rename",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&src.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            let mut client = self.transport.fileobject_client().await?;
            // The Storage API proto's MoveRequest carries separate
            // source/destination previous-version slots, so the new
            // split SPI maps cleanly: `if_source` -> source side,
            // `if_dest::MatchEtag` -> destination side.
            let source_previous_version = resource_identity_from(&opts.if_source);
            let destination_previous_version = match &opts.if_dest {
                IfDestExists::MatchEtag(etag) => resource_identity_from(&Some(etag.clone())),
                IfDestExists::Overwrite | IfDestExists::Fail => None,
            };
            let response = client
                .r#move(fo::MoveRequest {
                    source_resource_address: src.resolved_address.to_string(),
                    source_previous_version,
                    destination_resource_address: dest.resolved_address.to_string(),
                    destination_previous_version,
                })
                .await
                .map_err(map_status)?;
            let resource_identity = response.into_inner().resource_identity;
            let metadata_uri =
                committed_metadata_uri(&dest.resolved_address, resource_identity.as_ref());
            self.stash_message(metadata_uri, opts.message.as_deref())
                .await;
            Ok(())
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn update_metadata(
        &self,
        target: ResolvedTarget,
        opts: UpdateMetadataOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.update_metadata",
            op = "update_metadata",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&target.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        let result = race_cancel(cancel.as_ref(), async move {
            if opts.if_match.is_some() {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service update_metadata cannot honor object-level if_match: \
                     the metadata service uses per-key etags, not an object identity",
                ));
            }
            let mut client = self.transport.metadata_client().await?;
            // The caller's value under the message key stands: the message is
            // written only when `user_metadata_set` carries no entry under it.
            let caller_sets_message_key = opts.user_metadata_set.contains_key(MESSAGE_METADATA_KEY);
            for (key, value) in opts.user_metadata_set {
                client
                    .update_metadata(md::UpdateMetadataRequest {
                        uri: target.resolved_address.to_string(),
                        user_metadata_key: key,
                        user_metadata: Some(md_value_string(value)),
                        expected_etag: None,
                    })
                    .await
                    .map_err(map_status)?;
            }
            for key in opts.user_metadata_remove {
                client
                    .delete_metadata(md::DeleteMetadataRequest {
                        uri: target.resolved_address.to_string(),
                        user_metadata_key: key,
                        expected_etag: None,
                    })
                    .await
                    .map_err(map_status)?;
            }
            if !caller_sets_message_key {
                self.stash_message(target.resolved_address.as_str(), opts.message.as_deref())
                    .await;
            }
            let mut object_client = self.transport.fileobject_client().await?;
            let stat = object_client
                .stat(fo::StatRequest {
                    resource_address: target.resolved_address.to_string(),
                })
                .await
                .map_err(map_status)?;
            let info = require_field(stat.into_inner().resource_info, "stat.resource_info")?;
            let mut object_info = object_info_from(target.resolved_address.clone(), &info);
            if let Some(extra) = self.fetch_standard_metadata(&target).await? {
                merge_standard_metadata_into_object(&mut object_info, extra);
            }
            Ok(backend_item_info_from_object(object_info))
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    /// Watch one folder. Every watch of a folder on this connection whose
    /// bearer has the same [`BearerIdentity`] shares one server stream: the
    /// first opens it, later ones attach to it, and the last to drop closes
    /// it. A watch under another identity shares or opens that identity's
    /// stream, so the service authorizes every bearer that watches a folder.
    ///
    /// A watch is live from the moment it attaches: it receives every event the
    /// folder's stream delivers after that. One of those can be a change the
    /// service emitted just before the attach, as a stream of its own can begin
    /// just after its call; a watch never misses an event delivered while it is
    /// attached. A reconnect, a `Lapsed` or the watch's end reaches every
    /// subscriber of the folder once.
    pub async fn watch_directory(
        &self,
        prefix: ResolvedTarget,
        opts: WatchDirectoryOptions,
        cancel: Option<CancellationToken>,
    ) -> Result<WatchSubscription> {
        let span = tracing::debug_span!(
            "omniverse_storage_service.watch_directory",
            op = "watch_directory",
            plugin = "omniverse-storage-service",
            "object.address" = %RedactedUrl(&prefix.resolved_address),
            outcome = tracing::field::Empty,
        );
        let _guard = span.enter();
        // The storage service refuses the deep-prefix filter a recursive
        // subscription needs, and only after a round trip, as an
        // `InvalidArgument` that reads as a caller bug. Refuse before any
        // request instead, as `list` does for a recursive listing.
        if opts.recursive {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: recursive watch_directory is not supported by this \
                 plugin; watch each directory non-recursively",
            ));
        }
        let result = race_cancel(cancel.as_ref(), async move {
            // The bearer and its identity are read as one pair: the folder this
            // watch shares was opened under that identity.
            let auth = self.transport.auth_state();
            let opened_generation = auth.generation();
            let (bearer, identity) = auth.bearer_with_identity();
            let transport = self.transport.clone();
            let address = prefix.resolved_address;
            let key = address.to_string();
            let open = move || {
                let (transport, address, bearer) =
                    (transport.clone(), address.clone(), bearer.clone());
                async move {
                    let filter_groups = build_watch_filter_groups(address.as_str());
                    // A subscription always starts live. The service's
                    // reconnect token is held by the bridge and used only to
                    // keep this one subscription alive across a transport loss
                    // or a new bearer.
                    let server_stream = open_watch_stream(
                        &transport,
                        filter_groups.clone(),
                        None,
                        bearer.as_deref(),
                    )
                    .await?;
                    Ok(FolderStream {
                        prefix: address,
                        transport,
                        filter_groups,
                        server_stream,
                        opened_generation,
                    })
                }
            };
            self.watch_hub.watch(key, identity, open).await
        })
        .await;
        span.record("outcome", if result.is_ok() { "ok" } else { "err" });
        result
    }

    pub async fn watch_address_roots(
        &self,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendAddressRootsStream> {
        self.watch_address_roots_with_identity(cancel)
            .await
            .map(|(_, stream)| stream)
    }

    /// Capture the address-space generation before listing and capability
    /// probes. Same-identity refreshes on discovery connections keep the
    /// snapshot valid; direct endpoints also fence opaque bearer replacements.
    pub(crate) async fn watch_address_roots_with_identity(
        &self,
        cancel: Option<CancellationToken>,
    ) -> Result<(
        crate::transport::AddressSpaceGeneration,
        BackendAddressRootsStream,
    )> {
        race_cancel(cancel.as_ref(), async move {
            // Block until interactive sign-in installs a bearer; without it
            // services discovery (and hence ListTopLevelAddresses) 401s
            // against auth-required deployments.
            //
            // Skipped for a connection configured with a direct gRPC endpoint:
            // it publishes no auth-config, so no grant can run and no token will
            // ever arrive. Waiting there is not slow, it is unbounded — and
            // nothing downstream needs a bearer, since the interceptor simply
            // sends no `authorization` header when the cell is empty.
            if self.transport.requires_bearer() {
                self.transport.auth_state().wait_for_token().await;
            }
            // Discovery exposes browse roots and routes but no delta feed.
            // Emit a single Snapshot so the host's per-connection
            // watcher gets the current view, then end the stream. When the
            // upstream service publishes Added/Removed events, replace this
            // with a real bridge.
            let generation = self.transport.address_space_generation();
            let discovered = self.discover_root_capabilities(None).await?;
            tracing::debug!(
                target: "ovstorage.omniverse_storage_service.backend",
                plugin = "omniverse-storage-service",
                // The locator is operator-configured and may carry userinfo,
                // so it is rendered like every server-supplied address here.
                service_url = %redacted_address(&self.service_locator),
                count = discovered.len(),
                "omniverse-storage-service: address space discovered",
            );
            let backend_kind = config_kind();
            let connection_id = ConnectionId(format!(
                "omniverse-storage-service:{}",
                self.service_locator
            ));
            // Listing the roots ran services discovery, so the services are known.
            let services = self.transport.root_services();
            let mut roots = Vec::with_capacity(discovered.len());
            for (address, visibility, capabilities) in discovered {
                roots.push(AddressRoot {
                    services: services.entries.clone(),
                    services_refreshed_at_unix_nanos: services.refreshed_at_unix_nanos,
                    case_insensitive: false,
                    address,
                    display_name: None,
                    backend_kind: backend_kind.to_string(),
                    connection_id: Some(connection_id.clone()),
                    capabilities,
                    source: RouteSource::ConnectionContributed {
                        connection_id: connection_id.clone(),
                    },
                    visibility,
                    user_metadata: UserMetadata::new(),
                });
            }
            let snapshot = Ok(AddressRootsChange::Snapshot(roots));
            let stream: BackendAddressRootsStream =
                Box::pin(futures::stream::once(async move { snapshot }));
            Ok((generation, stream))
        })
        .await
    }

    pub async fn check_access(
        &self,
        target: ResolvedTarget,
        ops: AccessOps,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        race_cancel(cancel.as_ref(), async move {
            let mut file_client = self.transport.fileobject_client().await?;
            let response = file_client
                .stat(fo::StatRequest {
                    resource_address: target.resolved_address.to_string(),
                })
                .await
                .map_err(map_status)?;
            let identity = response
                .into_inner()
                .resource_info
                .and_then(|info| info.resource_identity);
            let granted = self
                .fetch_acl_grants(&target, non_empty_identity(identity.as_ref()))
                .await?;
            let denied_ops = AccessOps {
                read: ops.read && !granted.read,
                write: ops.write && !granted.write,
                delete: ops.delete && !granted.delete,
                update_metadata: ops.update_metadata && !granted.update_metadata,
            };
            let allowed = !denied_ops.read
                && !denied_ops.write
                && !denied_ops.delete
                && !denied_ops.update_metadata;
            Ok(AccessDecision {
                allowed,
                denied_ops,
                reason: if allowed {
                    None
                } else {
                    Some("omniverse-storage-service: object ACL does not grant the requested operations".into())
                },
            })
        })
        .await
    }
}

fn extract_chunk(frame: fo::ReadFromAddressResponse) -> Result<Bytes> {
    use fo::read_from_address_response::ReplyType;
    match frame.reply_type {
        Some(ReplyType::Chunk(chunk)) => Ok(chunk.chunk),
        Some(ReplyType::ResourceInfo(_)) => Err(Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service: server sent ResourceInfo mid-stream",
        )),
        Some(ReplyType::Redirect(_)) => Err(Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service: server sent Redirect after Chunk frames; \
             redirect path is mutually exclusive with chunk delivery",
        )),
        None => Err(Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service: empty Read frame",
        )),
    }
}

fn extract_read_chunk(frame: fo::ReadResponse) -> Result<Bytes> {
    use fo::read_response::ReplyType;
    match frame.reply_type {
        Some(ReplyType::Chunk(chunk)) => Ok(chunk.chunk),
        Some(ReplyType::Metadata(_)) => Err(Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service: server sent Metadata mid-stream",
        )),
        Some(ReplyType::Redirect(_)) => Err(Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service: server sent Redirect after Chunk frames; \
             redirect path is mutually exclusive with chunk delivery",
        )),
        None => Err(Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service: empty Read frame",
        )),
    }
}

/// Unified body-delivery shape returned by the read path.
enum ReadBody {
    Empty,
    Chunks(Pin<Box<dyn Stream<Item = ovstorage_plugin::Result<Bytes>> + Send>>),
    Redirect(fo::Redirect),
}

/// Read a caller-supplied etag as a Storage API ResourceIdentity.
///
/// This is not address-level version selection. The SPI version selector is
/// the URL returned by version listing; `if_match` is the opaque etag token
/// from a prior operation on the same address. The Storage API names that token
/// `ResourceIdentity`, so a successful identity read is the server-side
/// precondition check. If the server has discarded or rejects the identity,
/// map that refusal to `PreconditionFailed` with identity context.
async fn fetch_read_by_identity(
    client: &mut crate::transport::FileObject,
    target: &ResolvedTarget,
    etag: &str,
) -> Result<(ObjectInfo, ReadBody)> {
    let mut response = client
        .read(fo::ReadRequest {
            resource_identity: Some(fo::ResourceIdentity {
                encoded_identity: etag.to_string(),
            }),
            download_preference: None,
        })
        .await
        .map_err(|status| {
            map_identity_precondition_status(status, &target.resolved_address, "read")
        })?;
    use fo::read_response::ReplyType;
    let first = read_message(&mut response)
        .await
        .map_err(|status| {
            map_identity_precondition_status(status, &target.resolved_address, "read")
        })?
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: read stream closed before first reply",
            )
        })?;
    let object_info = match first.reply_type {
        Some(ReplyType::Metadata(metadata)) => {
            object_info_from_read_metadata(target.resolved_address.clone(), Some(&metadata), etag)
        }
        Some(ReplyType::Chunk(_)) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: server sent Chunk before Metadata",
            ));
        }
        Some(ReplyType::Redirect(_)) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: server sent Redirect before Metadata",
            ));
        }
        None => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: Read reply_type missing on first frame",
            ));
        }
    };
    let second = read_message(&mut response).await.map_err(|status| {
        map_identity_precondition_status(status, &target.resolved_address, "read")
    })?;
    let body = match second.and_then(|frame| frame.reply_type) {
        Some(ReplyType::Chunk(chunk)) => {
            let first_chunk = futures::stream::once(async move { Ok(chunk.chunk) });
            let rest = response
                .into_inner()
                .map(|frame| frame.map_err(map_status).and_then(extract_read_chunk));
            let stream: Pin<Box<dyn Stream<Item = ovstorage_plugin::Result<Bytes>> + Send>> =
                Box::pin(first_chunk.chain(rest));
            ReadBody::Chunks(stream)
        }
        Some(ReplyType::Redirect(redirect)) => ReadBody::Redirect(redirect),
        Some(ReplyType::Metadata(_)) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: server sent Metadata mid-stream",
            ));
        }
        None => ReadBody::Empty,
    };
    Ok((object_info, body))
}

fn object_info_from_read_metadata(
    address: Url,
    metadata: Option<&fo::Metadata>,
    etag: &str,
) -> ObjectInfo {
    let fields = fields_from_metadata(metadata, Some(etag.to_string()).filter(|s| !s.is_empty()));
    ObjectInfo {
        etag_strength: fields.etag_strength,
        address,
        kind: ObjectKind::File,
        etag: fields.etag,
        version: None,
        size: fields.size,
        mtime: fields.mtime,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

fn default_object_info(address: Url, kind: ObjectKind) -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address,
        kind,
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
    }
}

fn backend_item_info_from_object(info: ObjectInfo) -> BackendItemInfo {
    BackendItemInfo {
        etag_strength: info.etag_strength,
        kind: info.kind,
        etag: info.etag,
        version: info.version,
        size: info.size,
        mtime: info.mtime,
        checksums: info.checksums,
        effective_permissions: info.effective_permissions,
        system_metadata: info.system_metadata,
        user_metadata: info.user_metadata,
        modified_by: info.modified_by,
        versioned_address: None,
    }
}

/// A loggable form of a server-supplied address.
///
/// **The redactor for every diagnostic that names a rejected address**, in the
/// `warn!` and in `parse_server_address`'s own errors, which four call sites
/// propagate to the host. A server-supplied address can carry userinfo or a
/// signed query, so echoing it verbatim writes a password or a signature to
/// whatever sink receives the error — past the [`RedactedUrl`] policy the rest
/// of this crate applies.
///
/// Three cases, and each is rendered for what it can still tell an operator
/// rather than by one rule:
///
/// - A base-able URL prints as scheme, host and path. Userinfo lands in
///   `username()`/`password()` and the query is dropped, neither of which
///   `RedactedUrl` emits.
/// - A **cannot-be-a-base** URL has no host, and its `path()` is the entire
///   opaque payload — userinfo, query and all — so [`RedactedUrl`], which
///   writes `scheme://` and then the path, would print the whole string.
///   (`ovstorage_plugin`'s separate copy of that type withholds the class;
///   this crate's does not, and it is this crate's that is in scope here.)
///   That is not a corner case: being that class is one of the two conditions
///   `parse_server_address` rejects on, so it is a common input to this
///   function precisely when redaction matters.
/// - Anything `Url::parse` refuses has no structure to redact at all.
///
/// The byte count is a deliberate concession: it narrows a fixed-format
/// credential slightly, and it is often the only thing that makes a rejection
/// diagnosable.
pub(crate) fn redacted_address(raw: &str) -> String {
    match Url::parse(raw) {
        Ok(url) if !url.cannot_be_a_base() => RedactedUrl(&url).to_string(),
        Ok(url) => format!("<opaque {} address, {} bytes>", url.scheme(), raw.len()),
        Err(_) => format!("<unparseable address, {} bytes>", raw.len()),
    }
}

/// Normalize an address the server returned, refusing one that names a
/// different node than it spells.
///
/// Same class as an address arriving over the plugin ABI, and the same
/// asymmetry: normalizing a *request* is the point, but a server's answer is a
/// claim about which object it named, so rewriting it retargets that claim. A
/// server answering `omniverse://h/public%2F..%2Fprivate/secret` for that
/// literal object would otherwise have it silently remapped.
///
/// Only dot-segment resolution can move an address to a different object, so
/// that is all this refuses; host case, the empty authority path, the fragment
/// and escape spelling are normalized through.
///
/// The parse alone was also not enough for a second reason: `Stack`
/// canonicalizes requests, so an un-normalized server address later compared
/// against a canonicalized prefix (`strip_prefix`, below) fails a containment
/// check it should pass, and a legitimate event is dropped as out-of-prefix.
pub(crate) fn parse_server_address(raw: &str, label: &'static str) -> Result<Url> {
    let url = Url::parse(raw).map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!(
                "omniverse-storage-service: invalid {label} {}: {err}",
                redacted_address(raw)
            ),
        )
    })?;
    // Two steps can move a returned address and both are checked.
    // `parsing_preserves_node` answers for `Url::parse` itself, which resolves
    // dot segments, removes ASCII TAB/LF/CR and folds `\` on a special scheme
    // before `canonicalize_preserves_node` can see any of them — so a server
    // answering `omni://server/public/../private/secret` would otherwise arrive
    // already flattened and pass as a fixed point.
    if url.cannot_be_a_base()
        || !ovstorage::parsing_preserves_node(raw)
        || !ovstorage::canonicalize_preserves_node(&url)
    {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "omniverse-storage-service: {label} {} resolves elsewhere, so a caller \
                 acting on it would reach a different object",
                redacted_address(raw)
            ),
        ));
    }
    Ok(ovstorage::canonicalize(url))
}

fn map_identity_precondition_status(
    status: tonic::Status,
    address: &Url,
    op: &'static str,
) -> Error {
    match status.code() {
        tonic::Code::NotFound | tonic::Code::FailedPrecondition => Error::new(
            ErrorCode::PreconditionFailed,
            format!(
                "omniverse-storage-service {op}: supplied identity does not name readable bytes for {}",
                RedactedUrl(address),
            ),
        )
        .with_context(ErrorContext::Identity { new_etag: None }),
        _ => map_status(status),
    }
}

/// One version listing entry, or `None` when the server named it with an
/// address no caller could act on.
///
/// A version listing is a listing: omit the entry rather than failing the page
/// and hiding every other version with it — including the ones the caller can
/// act on. This mirrors `blob_to_version_item` in the Azure plugin, which omits
/// for exactly this reason.
fn object_info_from_version_proto(v: ver::VersionInfo) -> Result<Option<ObjectInfo>> {
    let Some(address) = version_resource_address(&v)? else {
        return Ok(None);
    };
    Ok(Some(version_item_info(address, &v)))
}

/// The `ObjectInfo` for one `EnumerateVersions` item at its server address.
///
/// A version item's address already names exactly one version, so it is its
/// own pin: `versioned_address` is that address verbatim, never a query the
/// client synthesized, because the service's version spellings are opaque.
fn version_item_info(address: Url, item: &ver::VersionInfo) -> ObjectInfo {
    let mut info = default_object_info(address.clone(), ObjectKind::File);
    describe_pinned_version(&mut info, address, item);
    info
}

/// Make `info` describe the version `item`, pinned at `pin`.
///
/// The identity fields come from the item's own `resource_info`, so the etag,
/// size and mtime describe the version the pin names; `address` and `kind`
/// stay as they are, because the pin is the answer and not the question. An
/// item without `resource_info` has nothing to describe itself with, so the
/// facts already in `info` stand.
fn describe_pinned_version(info: &mut ObjectInfo, pin: Url, item: &ver::VersionInfo) {
    if let Some(resource_info) = item.resource_info.as_ref() {
        let mut described = object_info_from(info.address.clone(), resource_info);
        described.kind = info.kind;
        *info = described;
    }
    info.versioned_address = Some(pin);
}

/// `None` when the server's `resource_address` is not one a caller could act on.
///
/// An address that does not survive canonicalization names a different object
/// than it spells, so acting on it would reach the wrong version. That is a
/// property of the one entry, not of the page, so it is dropped with a `warn!`
/// rather than propagated — the absent `resource_address` below stays an error
/// because it is a malformed response rather than an unaddressable object.
fn version_resource_address(v: &ver::VersionInfo) -> Result<Option<Url>> {
    let raw = v
        .resource_address
        .as_deref()
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: EnumerateVersions item has no resource_address",
            )
        })?;
    match parse_server_address(raw, "version resource_address") {
        Ok(url) => Ok(Some(url)),
        Err(error) => {
            tracing::warn!(
                target: "ovstorage::services_client",
                address = %redacted_address(raw),
                reason = %error.message(),
                "omniverse-storage-service: version resource_address is not addressable; \
                 omitted from the version listing",
            );
            Ok(None)
        }
    }
}

struct LatestVersionPicker {
    order: Option<ver::VersionsOrder>,
    selected: Option<SelectedVersion>,
}

struct SelectedVersion {
    /// The winning entry as the server sent it, converted only in `finish`.
    ///
    /// Selection is on `versions_order` ALONE. Converting here and skipping an
    /// entry whose address does not survive canonicalization would answer
    /// "latest" with an older version — the caller asked which version is
    /// newest and would be handed stale bytes with nothing saying so. The
    /// skip-and-warn policy the listing paths use is right there because the
    /// caller still sees the rest of the page; a single-answer call has no
    /// such remainder, so an unusable winner is an error.
    item: ver::VersionInfo,
    sorting_key: Option<String>,
}

impl LatestVersionPicker {
    fn new() -> Self {
        Self {
            order: None,
            selected: None,
        }
    }

    fn observe_frame(&mut self, frame: ver::EnumerateVersionsResponse) -> Result<bool> {
        let order = ver::VersionsOrder::try_from(frame.versions_order)
            .unwrap_or(ver::VersionsOrder::Unspecified);
        if order == ver::VersionsOrder::Unspecified {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: EnumerateVersions returned VERSIONS_ORDER_UNSPECIFIED",
            ));
        }
        if let Some(previous) = self.order {
            if previous != order {
                return Err(Error::new(
                    ErrorCode::Internal,
                    "omniverse-storage-service: EnumerateVersions changed versions_order mid-stream",
                ));
            }
        } else {
            self.order = Some(order);
        }

        match order {
            ver::VersionsOrder::NewestFirst => {
                // The first entry the server sent, addressable or not.
                if self.selected.is_none()
                    && let Some(item) = frame.items.into_iter().next()
                {
                    self.selected = Some(SelectedVersion {
                        item,
                        sorting_key: None,
                    });
                    return Ok(true);
                }
            }
            ver::VersionsOrder::OldestFirst => {
                if let Some(item) = frame.items.into_iter().next_back() {
                    self.selected = Some(SelectedVersion {
                        item,
                        sorting_key: None,
                    });
                }
            }
            ver::VersionsOrder::ByKey => {
                for item in frame.items {
                    let sorting_key = item.sorting_key.clone().ok_or_else(|| {
                        Error::new(
                            ErrorCode::Unsupported,
                            "omniverse-storage-service: versions_order=BY_KEY item has no sorting_key",
                        )
                    })?;
                    // Per the vendored storage API proto,
                    // VERSIONS_ORDER_BY_KEY sorts ascending by sorting_key
                    // lexicographically, so the latest item is the greatest
                    // sorting_key under string comparison.
                    let replace = self
                        .selected
                        .as_ref()
                        .and_then(|selected| selected.sorting_key.as_ref())
                        .map(|current| sorting_key.as_str() > current.as_str())
                        .unwrap_or(true);
                    if replace {
                        self.selected = Some(SelectedVersion {
                            item,
                            sorting_key: Some(sorting_key),
                        });
                    }
                }
            }
            ver::VersionsOrder::Unspecified => unreachable!("handled above"),
        }
        Ok(false)
    }

    /// The winning entry and its parsed server address; `NotFound` when the
    /// stream carried no versions.
    ///
    /// The winner's address is parsed here, and a failure is propagated rather
    /// than skipped: there is no next-best answer to "which version is latest".
    fn into_selected(self) -> Result<(Url, ver::VersionInfo)> {
        let selected = self.selected.ok_or_else(|| {
            Error::new(
                ErrorCode::NotFound,
                "omniverse-storage-service: EnumerateVersions returned no versions",
            )
        })?;
        let raw = selected
            .item
            .resource_address
            .as_deref()
            .filter(|address| !address.is_empty())
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service: EnumerateVersions item has no resource_address",
                )
            })?;
        let address = parse_server_address(raw, "latest version resource_address")?;
        Ok((address, selected.item))
    }

    fn finish(self) -> Result<ObjectInfo> {
        let (address, item) = self.into_selected()?;
        Ok(version_item_info(address, &item))
    }
}

/// Read the latest version at the address via `ReadFromAddress`.
///
/// `expected` is the caller's `if_match` pin. It is compared with the identity
/// the first frame names, before the stream is polled again, so a body that
/// stalls or fails after the metadata cannot hide a refusal already known. A
/// first frame that names no identity leaves the pin unenforced.
async fn fetch_read_from_address(
    client: &mut crate::transport::FileObject,
    target: &ResolvedTarget,
    expected: Option<&str>,
) -> Result<(ObjectInfo, ReadBody)> {
    let mut response = client
        .read_from_address(fo::ReadFromAddressRequest {
            resource_address: target.resolved_address.to_string(),
            download_preference: None,
        })
        .await
        .map_err(map_status)?;
    use fo::read_from_address_response::ReplyType;
    let first = read_message(&mut response)
        .await
        .map_err(map_status)?
        .ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: read stream closed before first reply",
            )
        })?;
    let object_info = match first.reply_type {
        Some(ReplyType::ResourceInfo(info)) => {
            object_info_from(target.resolved_address.clone(), &info)
        }
        Some(ReplyType::Chunk(_)) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: server sent Chunk before ResourceInfo",
            ));
        }
        Some(ReplyType::Redirect(_)) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: server sent Redirect before ResourceInfo",
            ));
        }
        None => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: ReadFromAddress reply_type missing on first frame",
            ));
        }
    };
    if let Some(expected) = expected
        && let Some(current) = object_info.etag.as_deref()
        && expected != current
    {
        return Err(Error::new(
            ErrorCode::PreconditionFailed,
            "omniverse-storage-service read: if_match does not match current identity",
        )
        .with_context(ErrorContext::Identity {
            new_etag: object_info.etag,
        }));
    }
    let second = read_message(&mut response).await.map_err(map_status)?;
    let body = match second.and_then(|frame| frame.reply_type) {
        Some(ReplyType::Chunk(chunk)) => {
            let first_chunk = futures::stream::once(async move { Ok(chunk.chunk) });
            let rest = response
                .into_inner()
                .map(|frame| frame.map_err(map_status).and_then(extract_chunk));
            let stream: Pin<Box<dyn Stream<Item = ovstorage_plugin::Result<Bytes>> + Send>> =
                Box::pin(first_chunk.chain(rest));
            ReadBody::Chunks(stream)
        }
        Some(ReplyType::Redirect(redirect)) => ReadBody::Redirect(redirect),
        Some(ReplyType::ResourceInfo(_)) => {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: server sent ResourceInfo mid-stream",
            ));
        }
        None => ReadBody::Empty,
    };
    Ok((object_info, body))
}

/// Build the SPI's `ReadRedirect` from the proto `Redirect` frame.
///
/// Storage-core's `Redirect.method` is deprecated; we default to GET
/// unless the server explicitly sets it. Headers round-trip verbatim so
/// the host's redirect follower replays signed-URL parameters
/// (`x-amz-*`, `Authorization`, etc.) the server stamped on.
///
/// The stack product token, when the host declared one, leads the redirect's
/// `User-Agent`, so the storage the server federates to sees the same product
/// that the service itself does.
fn build_read_redirect(
    redirect: fo::Redirect,
    identity: Option<String>,
    product_token: Option<&str>,
) -> ReadRedirect {
    #[allow(deprecated)]
    let method = if redirect.method.trim().is_empty() {
        "GET".to_string()
    } else {
        redirect.method.clone()
    };
    let headers: Vec<(String, String)> = redirect
        .additional_headers
        .iter()
        .map(|h| (h.name.clone(), h.value.clone()))
        .collect();
    let headers = ovstorage_plugin::product_identity::redirect_headers(product_token, headers);
    let url = redirect.redirect_target_url;
    // Server doesn't publish a redirect TTL today; one hour matches the
    // signed-URL window storage backends typically grant.
    let expires_at = std::time::SystemTime::now() + std::time::Duration::from_secs(3600);
    // The cloud's HTTP ETag is not the Storage API ResourceIdentity, so
    // etag_header stays None. A declared identity comes from an identity-based
    // Read, whose redirect serves that resource version. Address-based reads
    // obtain this pinned redirect before declaring the observed identity;
    // their original redirect can follow the address across replacements.
    // ResourceIdentity is a cache key by contract (see convert::etag_strength),
    // so the declared identity is Strong. A missing identity declares nothing.
    let response_parsing = ResponseParsing {
        etag_header: None,
        etag_strength: EtagStrength::Strong,
        declared_etag: identity,
        ..ResponseParsing::default()
    };
    ReadRedirect {
        request: HttpRequest {
            method,
            url: url.clone(),
            headers,
        },
        response_parsing,
        expires_at,
        scope: RedirectScope {
            physical_url_prefix: url,
            operations: AccessOps {
                read: true,
                ..Default::default()
            },
            expires_at,
            // The headers are copied straight out of the service's response;
            // this plugin did not mint them and cannot state what they cover.
            credential: RedirectCredential::Unspecified,
        },
        audit_id: String::new(),
        policy_epoch: 0,
    }
}

fn md_value_string(value: String) -> ovstorage_services_protos::google::protobuf::Value {
    use ovstorage_services_protos::google::protobuf::{Value, value::Kind};
    Value {
        kind: Some(Kind::StringValue(value)),
    }
}

impl OmniverseStorageBackend {
    async fn send_inline_write(
        &self,
        target: ResolvedTarget,
        body: Body,
        opts: WriteOptions,
    ) -> Result<WriteResult> {
        // Map IfDestExists to Storage API WriteParameters.previous_version:
        // - Overwrite -> no precondition
        // - MatchEtag(s) -> compare-and-swap on the destination's
        //   current identity
        // - Fail -> the Storage API wire has no fail-if-exists primitive;
        //   refuse loudly (matches `supports_no_overwrite_write = false`).
        let previous_version = match &opts.if_dest {
            IfDestExists::Overwrite => None,
            IfDestExists::MatchEtag(etag) => resource_identity_from(&Some(etag.clone())),
            IfDestExists::Fail => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service: write with if_dest=Fail is not supported by this backend \
                     (Storage API wire has no fail-if-exists primitive; \
                     Capabilities.supports_no_overwrite_write = false)",
                ));
            }
        };
        let mut client = self.transport.fileobject_client().await?;
        let (data_object_size, body_stream) = body_to_chunk_stream(body, opts.size_hint).await?;
        let params = fo::WriteRequest {
            write_request_type: Some(fo::write_request::WriteRequestType::Params(
                fo::WriteParameters {
                    destination_resource_address: target.resolved_address.to_string(),
                    previous_version,
                    data_object_size,
                    upload_preference: Some(fo::UploadPreference::Body as i32),
                },
            )),
        };
        let (request_stream, source_err) = build_write_request_stream(params, body_stream);
        // `.fuse()` keeps the receiver safe to re-poll after it has
        // resolved — without it, the second select! below would panic
        // with "called after complete" on the clean-EOS path.
        use futures::future::FutureExt;
        let mut source_err = source_err.fuse();

        // We can't truly cancel a tonic 0.14 client-streaming RPC
        // mid-flight — `Grpc::streaming` wraps the request stream as
        // `s.map(Ok)`, so source errors can't reach h2's error path,
        // and dropping the response future / response stream lets h2
        // send END_STREAM gracefully rather than RST_STREAM. A
        // truncated upload can therefore finalize on the server. The
        // OmniverseStorageService doesn't validate received bytes
        // against `WriteParameters.data_object_size` either, so we
        // can't rely on server-side rejection. Best we can do from
        // the client is surface the source error to the caller so it
        // never silently reports success on a partial upload.
        let response = tokio::select! {
            biased;
            Ok(err) = &mut source_err => return Err(err),
            resp = client.write(request_stream) => resp.map_err(map_status)?,
        };
        let mut server_stream = response.into_inner();
        let mut last_resource_info: Option<fo::ResourceInfo> = None;
        loop {
            tokio::select! {
                biased;
                Ok(err) = &mut source_err => return Err(err),
                msg = server_stream.message() => {
                    let Some(msg) = msg.map_err(map_status)? else { break };
                    use fo::write_response::WriteResponseType;
                    match msg.write_response_type {
                        Some(WriteResponseType::WriteChunksAccepted(_)) => continue,
                        Some(WriteResponseType::ResourceInfo(info)) => {
                            last_resource_info = Some(info);
                        }
                        Some(WriteResponseType::WriteRedirect(_))
                        | Some(WriteResponseType::MultipartUpload(_)) => {
                            return Err(Error::new(
                                ErrorCode::Unsupported,
                                "omniverse-storage-service: server demanded redirect mid-inline-write; \
                                 host should call write_redirect for this size class",
                            ));
                        }
                        None => {}
                    }
                }
            }
        }
        // Server-stream end and source-error can land in the same
        // poll cycle. Prefer the source error over the (potentially
        // truncated) server response.
        if let Some(Ok(err)) = source_err.now_or_never() {
            return Err(err);
        }
        let info = last_resource_info.ok_or_else(|| {
            Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: write stream closed without ResourceInfo",
            )
        })?;
        let address = target.resolved_address;
        let metadata_uri = committed_metadata_uri(&address, info.resource_identity.as_ref());
        self.stash_write_annotations(
            metadata_uri,
            opts.user_metadata.as_ref(),
            opts.message.as_deref(),
        )
        .await?;
        Ok(WriteResult {
            info: object_info_from(address, &info),
        })
    }

    async fn start_write_redirect(
        &self,
        target: ResolvedTarget,
        opts: WriteOptions,
    ) -> Result<WriteRedirectBatch> {
        // Map IfDestExists to Storage API WriteParameters.previous_version
        // (see send_inline_write for the full rationale on each arm).
        let previous_version = match &opts.if_dest {
            IfDestExists::Overwrite => None,
            IfDestExists::MatchEtag(etag) => resource_identity_from(&Some(etag.clone())),
            IfDestExists::Fail => {
                return Err(Error::new(
                    ErrorCode::Unsupported,
                    "omniverse-storage-service: write with if_dest=Fail is not supported by this backend \
                     (Storage API wire has no fail-if-exists primitive; \
                     Capabilities.supports_no_overwrite_write = false)",
                ));
            }
        };
        // Redirect uploads emit `RedirectBodySource::UserBytes { len }`,
        // which the host's redirect follower drains exactly. Without
        // an upfront size we can't supply a finite `len` — emitting
        // `u64::MAX` would make any normal finite body fail at EOF.
        // The host falls back to write/write_stream when redirect is
        // not viable.
        let size = opts.size_hint.ok_or_else(|| {
            Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: write_redirect requires size_hint; \
                 host should fall through to write/write_stream",
            )
        })?;
        let mut client = self.transport.fileobject_client().await?;
        let preferred = preferred_upload_method(&mut client, &target, size).await?;
        if matches!(
            preferred,
            fo::UploadPreference::Body | fo::UploadPreference::Unspecified
        ) {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: server reports inline upload for this size; \
                 host should fall through to write/write_stream",
            ));
        }
        let params = fo::WriteRequest {
            write_request_type: Some(fo::write_request::WriteRequestType::Params(
                fo::WriteParameters {
                    destination_resource_address: target.resolved_address.to_string(),
                    previous_version,
                    data_object_size: size,
                    upload_preference: Some(preferred as i32),
                },
            )),
        };
        // No chunks — server must respond on the first frame with a redirect
        // or a multipart_upload control message.
        let empty: Pin<Box<dyn Stream<Item = Result<fo::WriteRequest>> + Send>> =
            futures::stream::empty().boxed();
        // No chunks → source can never error → the receiver here will
        // resolve with `RecvError` when the sender is dropped (stream
        // ends). We just discard it.
        let (request_stream, _source_err) = build_write_request_stream(params, empty);
        let response = client.write(request_stream).await.map_err(map_status)?;
        let mut server_stream = response.into_inner();
        let first = server_stream
            .message()
            .await
            .map_err(map_status)?
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::Internal,
                    "omniverse-storage-service: write stream closed before first reply",
                )
            })?;
        use fo::write_response::WriteResponseType;
        match first.write_response_type {
            Some(WriteResponseType::WriteRedirect(props)) => Ok(single_redirect_batch(
                &target,
                size,
                opts.message.clone(),
                opts.user_metadata.clone(),
                props,
                self.transport.product_token(),
            )),
            Some(WriteResponseType::MultipartUpload(mp)) => {
                multipart_redirect_batch(
                    self,
                    &target,
                    size,
                    opts.message.clone(),
                    opts.user_metadata.clone(),
                    mp,
                )
                .await
            }
            Some(WriteResponseType::ResourceInfo(_))
            | Some(WriteResponseType::WriteChunksAccepted(_)) => Err(Error::new(
                ErrorCode::Unsupported,
                "omniverse-storage-service: server accepted inline write but write_redirect was requested",
            )),
            None => Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: write_response_type missing on first redirect frame",
            )),
        }
    }

    /// Stash a committed write's `message` and then its `user_metadata`.
    ///
    /// Each stash is one `UpdateMetadata` RPC per key. A caller-supplied entry
    /// under [`MESSAGE_METADATA_KEY`] stands and the message is not sent at
    /// all, as on every other backend: `user_metadata` must be persisted while
    /// the message is droppable by contract, so the message never overwrites
    /// it. Otherwise the message stash is best-effort and runs whether or not
    /// a caller key fails; a caller-key failure is what propagates.
    async fn stash_write_annotations(
        &self,
        uri: &str,
        user_metadata: Option<&ovstorage_plugin::UserMetadata>,
        message: Option<&str>,
    ) -> Result<()> {
        let caller_carries_key =
            user_metadata.is_some_and(|map| map.contains_key(MESSAGE_METADATA_KEY));
        if !caller_carries_key {
            self.stash_message(uri, message).await;
        }
        self.stash_user_metadata(uri, user_metadata).await
    }

    // Stash opts.message under user_metadata key `x_ov_message` after a
    // successful mutating write. The caller's metadata is never overwritten by
    // the message: `stash_write_annotations` skips this when the caller's map
    // carries that key, and `update_metadata` skips it when
    // `user_metadata_set` carries the key.
    //
    // Best-effort, and unlike `stash_user_metadata` it stays that way: EVERY
    // failure is discarded — a metadata client that cannot be built and any
    // RPC error alike, not only `Unimplemented`. That is the contract's own
    // distinction rather than an oversight: `message` is a per-operation
    // annotation a backend may drop, while `user_metadata` must be surfaced
    // when it cannot be stored, so failing a committed write over a dropped
    // annotation would be wrong.
    async fn stash_message(&self, uri: &str, message: Option<&str>) {
        let Some(value) = message.filter(|m| !m.is_empty()) else {
            return;
        };
        let Ok(mut client) = self.transport.metadata_client().await else {
            return;
        };
        let _ = client
            .update_metadata(md::UpdateMetadataRequest {
                uri: uri.to_string(),
                user_metadata_key: MESSAGE_METADATA_KEY.to_string(),
                user_metadata: Some(md_value_string(value.to_string())),
                expected_etag: None,
            })
            .await;
    }

    /// Stash `user_metadata` with one `UpdateMetadata` RPC per key, after the
    /// object bytes have committed.
    ///
    /// Returns `ErrorCode::PartialCompletion` when a key **outside the reserved
    /// `ovstorage_` namespace** fails. The object is durable at that point and must not be re-written,
    /// so the error names the object data as committed and the user metadata as
    /// the stage that did not apply. The remedy depends on why the stash failed
    /// and is carried in `next_action` — see [`MetadataStashFailure`]; it is
    /// not always `update_metadata`.
    ///
    /// # Why the host's own reserved keys are exempt
    ///
    /// A failure confined to the `ovstorage_` reserved namespace warns and
    /// returns `Ok`. That looks like it contradicts the multi-stage durability
    /// rule, which says a metadata failure after a commit must surface — so
    /// the reasoning belongs here rather than in a merge commit nobody reads.
    ///
    /// **The `ovstorage_` namespace is the host's**, and on the deployments
    /// this matters for the keys in it are the host's too. A broker or REST
    /// branch running the default `UserMetadata` attribution strategy stamps
    /// `ovstorage_modified_by` into `user_metadata` on every mutating write —
    /// whether or not the caller asked for any metadata, since the stamp
    /// creates the map when there is none. If that stamp failing were to fail
    /// the write, then against a deployment whose metadata service is absent,
    /// *every* brokered write would return an error after its bytes had already
    /// committed — for callers who supplied no metadata and would not
    /// understand the failure. Losing an audit record is bad; converting every
    /// write into a post-commit error is worse, and it is the caller who pays
    /// for a decision the host made.
    ///
    /// Under `AttributionStrategy::Passthrough` the host stamps nothing, so
    /// that deployment never reaches this case at all.
    ///
    /// The rule the contract is actually protecting is *the caller must learn
    /// when what they asked for did not happen*. A caller who supplied metadata
    /// still learns. The operator, who owns the audit trail, learns from
    /// `warn_metadata_stash_failed`: it carries both denominators (whole map
    /// and caller keys), an `attribution_failed` flag for the one key they
    /// usually care about, and an `exempted` flag that is true exactly when
    /// this function downgraded a failure to `Ok` — so a downgrade is visible
    /// even for a reserved key that is not the attribution stamp.
    ///
    /// This also keeps the decision independent of which branches a host
    /// composes its attribution layer over. That is decided from each backend
    /// kind's own `supports_user_metadata` declaration, which is a static,
    /// per-kind answer: this plugin declares that it can carry user metadata,
    /// and whether a given root's deployment runs the metadata service is a
    /// fact the declaration does not resolve. Keying on the reserved namespace
    /// instead means this path does not depend on that declaration at all.
    ///
    /// # The consequence a caller can hit, stated
    ///
    /// The test is the `ovstorage_` **namespace**, not the one key the host
    /// actually plants, and the host strips that namespace out of
    /// client-supplied metadata only where an attribution layer is composed and
    /// stamping (`ovstorage-authz`'s `stamp_write` / `stamp_update_metadata`).
    /// A direct, unbrokered caller — or one on a `Passthrough` branch — can
    /// therefore reach this backend with an `ovstorage_`-prefixed key of their
    /// own, and it will be treated as the host's: warned about and not
    /// surfaced.
    ///
    /// That is accepted rather than overlooked. The namespace is documented as
    /// reserved for host-attested keys, so a caller writing into it is already
    /// outside the contract, and the failure direction is the safe one — they
    /// lose a key they were not entitled to set, with a warning, instead of
    /// every brokered write turning into a post-commit error.
    ///
    /// Narrowing the test to `ATTRIBUTION_KEY_MODIFIED_BY` would shrink that
    /// surface to one key, and is deliberately **not** done: the host planting
    /// a second reserved key later would then start failing writes over it and
    /// reintroduce exactly the defect this exemption exists to prevent. The
    /// namespace is the stable unit, and it is the host's.
    ///
    /// # Reporting granularity
    ///
    /// **The failure is reported per stash, not per key.** A map can be
    /// partially applied — the loop issues one RPC per key and some may
    /// succeed — so `failed: UserMetadata` means *at least one caller key* did
    /// not apply, not that none did. A key-count field in the payload would
    /// make the context metadata-specific rather than serving any compound
    /// operation.
    async fn stash_user_metadata(
        &self,
        uri: &str,
        user_metadata: Option<&ovstorage_plugin::UserMetadata>,
    ) -> Result<()> {
        let Some(map) = user_metadata.filter(|m| !m.is_empty()) else {
            return Ok(());
        };
        // Counted over CALLER keys only: they are what a `PartialCompletion`
        // reports on, so a "3 of 4 keys" message that included the host's
        // stamp would describe a map the caller never sent.
        let caller_total = map
            .keys()
            .filter(|key| !ovstorage_plugin::is_reserved_metadata_key(key))
            .count();
        let total = map.len();
        let mut client = match self.transport.metadata_client().await {
            Ok(client) => client,
            Err(err) => {
                let attribution_failed = map.keys().any(|key| {
                    key.eq_ignore_ascii_case(ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY)
                });
                let reason = err.to_string();
                warn_metadata_stash_failed(MetadataStashWarning {
                    // No RPC was dispatched, so every key failed.
                    failed: total,
                    total,
                    caller_failed: caller_total,
                    caller_total,
                    sample_key: "",
                    attribution_failed,
                    exempted: caller_total == 0,
                    service_unreachable: true,
                    reason: &reason,
                });
                if caller_total == 0 {
                    return Ok(());
                }
                // No RPC was dispatched, so nothing can have been applied.
                return Err(partial_metadata_error(
                    caller_total,
                    caller_total,
                    MetadataStashFailure::ClientUnavailable,
                    &err.to_string(),
                ));
            }
        };
        let mut failed = 0usize;
        let mut caller_failed = 0usize;
        let mut attribution_failed = false;
        // TWO samples, deliberately. `map` is a `HashMap`, so iteration order is
        // unspecified: a single sample shared between the warning and the error
        // lets the host stamp's failure message become the CALLER's `reason`
        // whenever the stamp happens to be visited first. That pairs a
        // per-cause situation computed from caller keys with a message from a
        // key the caller never sent, and it changes run to run on identical
        // input.
        let mut caller_first_failure: Option<(String, String)> = None;
        let mut any_first_failure: Option<(String, String)> = None;
        // `Unimplemented` is the server refusing to implement the call for
        // that key, so it definitively did not apply and re-issuing it repeats
        // the refusal. (Usually that means no metadata service at all, but the
        // proof only covers the keys that were refused.) Any other error may be
        // a lost response over a request that did apply, so one non-
        // `Unimplemented` CALLER failure downgrades the stash to `Unknown`.
        // Reserved-key failures do not vote: they never reach the caller.
        let mut every_caller_failure_was_unimplemented = true;
        for (key, value) in map {
            if let Err(status) = client
                .update_metadata(md::UpdateMetadataRequest {
                    uri: uri.to_string(),
                    user_metadata_key: key.clone(),
                    user_metadata: Some(md_value_string(value.clone())),
                    expected_etag: None,
                })
                .await
            {
                failed += 1;
                attribution_failed |=
                    key.eq_ignore_ascii_case(ovstorage_plugin::ATTRIBUTION_KEY_MODIFIED_BY);
                // The operator's sample is whichever key failed first,
                // reserved or not, so the warning names a key that really was
                // refused rather than the first CALLER key, which may not be
                // the one an operator is chasing.
                any_first_failure
                    .get_or_insert_with(|| (key.clone(), status.message().to_string()));
                if !ovstorage_plugin::is_reserved_metadata_key(key) {
                    caller_failed += 1;
                    every_caller_failure_was_unimplemented &=
                        status.code() == tonic::Code::Unimplemented;
                    caller_first_failure
                        .get_or_insert_with(|| (key.clone(), status.message().to_string()));
                }
            }
        }
        if let Some((key, reason)) = &any_first_failure {
            warn_metadata_stash_failed(MetadataStashWarning {
                failed,
                total,
                caller_failed,
                caller_total,
                sample_key: key,
                attribution_failed,
                exempted: caller_failed == 0,
                service_unreachable: false,
                reason,
            });
        }
        // Only reserved-namespace keys failed: the caller got everything they
        // asked for, so the write succeeded from where they stand.
        if caller_failed == 0 {
            return Ok(());
        }
        // A caller key failed, so a caller sample exists.
        // Not `unwrap_or_else`: `caller_failed` is incremented in the same
        // branch that sets this sample, and the `caller_failed == 0` early
        // return above is the only other path here. A default would be a silent
        // answer for a state the code has already proved impossible.
        let (_, reason) =
            caller_first_failure.expect("caller_failed > 0 implies a caller sample was recorded");
        // Keyed on the FAILED caller keys only, with no `caller_failed ==
        // caller_total` guard. A mixed run (some keys stored, the rest refused
        // `Unimplemented`) still has failed keys that no retry can store, so
        // routing it to `KeysRefused` would promise an `update_metadata` that
        // fails identically — the same non-terminating loop, one case further
        // out.
        let cause = if every_caller_failure_was_unimplemented {
            MetadataStashFailure::UnimplementedKeys
        } else {
            MetadataStashFailure::KeysRefused
        };
        Err(partial_metadata_error(
            caller_failed,
            caller_total,
            cause,
            &reason,
        ))
    }

    async fn fetch_standard_metadata(
        &self,
        target: &ResolvedTarget,
    ) -> Result<Option<StandardMetadata>> {
        self.fetch_standard_metadata_by_address(target.resolved_address.as_str(), false)
            .await
    }

    async fn stat_folder(&self, target: &ResolvedTarget, opts: &StatOptions) -> Result<ObjectInfo> {
        let folder = ovstorage_plugin::address::to_directory(&target.resolved_address)?;
        let extra = if wants_standard_metadata(opts.fields) {
            let (probe, metadata) = futures::join!(
                probe_folder_with_transport(&self.transport, &folder),
                with_pushback_scope(self.fetch_standard_metadata_by_address(folder.as_str(), true)),
            );
            // Probe errors win, preserving the slash-less stat fallback's NotFound handling.
            probe?;
            propagate_pushback(metadata)?
        } else {
            probe_folder_with_transport(&self.transport, &folder).await?;
            None
        };
        let mut info = default_object_info(target.resolved_address.clone(), ObjectKind::Directory);
        if let Some(extra) = extra {
            merge_standard_metadata_into_object(&mut info, extra);
        }
        Ok(info)
    }

    async fn fetch_standard_metadata_by_address(
        &self,
        address: &str,
        ignore_invalid_argument: bool,
    ) -> Result<Option<StandardMetadata>> {
        fetch_standard_metadata_with_transport(&self.transport, address, ignore_invalid_argument)
            .await
    }

    async fn pin_version(&self, info: &mut ObjectInfo, preserve_identity: bool) -> Result<()> {
        pin_version_with_transport(&self.transport, info, preserve_identity).await
    }

    /// Fetch the per-object `acl` user metadata key and translate it to the
    /// granted-op set. Mirrors the C++ provider_omnistorage parse at
    /// `StorageProvider.cpp:5966-6011`. Mapping:
    ///
    /// - `"read"`  → `AccessOps::read`
    /// - `"write"` → `AccessOps::write` + `AccessOps::update_metadata`
    ///   (writing object content implies writing user metadata)
    /// - `"admin"` → `AccessOps::delete` (the elevated permission the C++
    ///   client uses to gate destructive ops)
    ///
    /// The key is read at the caller's address and, concurrently, at the
    /// identity `Stat` returned; the identity's value wins, as in a
    /// standard metadata read. Absent `acl` key at both, or missing `metadata`
    /// user-metadata altogether → grant all ops. An `acl` value that is not a list grants nothing;
    /// unknown or non-string entries inside a list are ignored. The server
    /// is still the authoritative gate; `check_access` is a hint, and the
    /// actual RPC may return `PermissionDenied` even after an allowed
    /// decision.
    async fn fetch_acl_grants(
        &self,
        target: &ResolvedTarget,
        identity: Option<&str>,
    ) -> Result<AccessOps> {
        let address = target.resolved_address.as_str();
        let at_identity = async {
            match identity {
                Some(identity) if identity != address => self.fetch_acl_value(identity, true).await,
                _ => Ok(None),
            }
        };
        let (at_address, at_identity) =
            futures::try_join!(self.fetch_acl_value(address, false), at_identity)?;
        // As with standard metadata, the `acl` stored at the
        // identity `Stat` returned (where post-commit annotations land) wins
        // over the one stored at the caller's address.
        match at_identity.or(at_address) {
            Some(value) => Ok(parse_acl_grants(&value)),
            None => Ok(grant_all()),
        }
    }

    /// Read the `acl` key at one metadata URI. `Unimplemented` (no metadata
    /// service) counts as no key everywhere; `InvalidArgument` counts as no
    /// key only when `ignore_invalid_argument` is set (the identity read,
    /// where a service may refuse an identity as a metadata URI).
    async fn fetch_acl_value(
        &self,
        uri: &str,
        ignore_invalid_argument: bool,
    ) -> Result<Option<md::UserMetadataValue>> {
        let mut client = self.transport.metadata_client().await?;
        let response = match client
            .get_metadata(md::GetMetadataRequest {
                uri: uri.to_string(),
                user_metadata_keys: vec![ACL_METADATA_KEY.to_string()],
            })
            .await
        {
            Ok(resp) => resp,
            Err(status)
                if status.code() == tonic::Code::Unimplemented
                    || (ignore_invalid_argument
                        && status.code() == tonic::Code::InvalidArgument) =>
            {
                // Server has no metadata service (or refuses this URI); no
                // `acl` here, which falls back to "grant all" when neither
                // read finds one.
                return Ok(None);
            }
            Err(status) => return Err(map_status(status)),
        };
        Ok(response.into_inner().user_metadata.remove(ACL_METADATA_KEY))
    }

    async fn finalize_write_redirect(
        &self,
        target: ResolvedTarget,
        redirects: WriteRedirectBatch,
        results: RedirectResultBatch,
        attested_modified_by: Option<&str>,
    ) -> Result<WriteStep> {
        validate_redirect_results(&redirects, &results)?;
        let mut continuation = Continuation::decode(&redirects.continuation)?;
        // The metadata service is addressed by the resource the commit creates,
        // so this metadata cannot be applied until then — it rides in the
        // continuation and comes back through the caller. Where a host
        // attribution layer asserted a writer identity for this request, it
        // replaces the reserved namespace in the copy that travelled. Applied
        // once here so both commit shapes stash the same map.
        ovstorage_plugin::reassert_attribution(
            attested_modified_by,
            &mut continuation.user_metadata,
        );
        // Derive the destination from the authorized request address rather
        // than reading it back out of the blob. The broker's client-driven RPC
        // authenticates the blob and address binding, but direct SPI callers,
        // follower routes, and unsealed hosts have no equivalent Layer
        // guarantee. The commit and the abort take that derived destination,
        // and the metadata stash targets the identity the commit returns
        // (falling back to the derived destination when the response carries
        // no identity).
        let destination = target.resolved_address.to_string();
        let pending_message = continuation.message.clone();
        let pending_user_metadata = continuation.user_metadata.clone();
        let mut client = self.transport.fileobject_client().await?;
        match continuation.kind {
            ContinuationKind::SingleRedirect {
                completion_header_names,
            } => {
                let result = results.results.into_iter().next().ok_or_else(|| {
                    Error::new(
                        ErrorCode::InvalidArgument,
                        "omniverse-storage-service: single-redirect continuation expected one result",
                    )
                })?;
                if !(200..300).contains(&result.status_code) {
                    return Err(map_redirect_status(result.status_code, 0));
                }
                let additional_headers =
                    extract_completion_headers(&completion_header_names, &result.captured_headers);
                let response = client
                    .complete_redirect_upload(fo::CompleteRedirectUploadRequest {
                        destination_resource_address: destination,
                        additional_headers,
                    })
                    .await
                    .map_err(map_status)?;
                let info = require_field(
                    response.into_inner().resource_info,
                    "complete_redirect_upload.resource_info",
                )?;
                let metadata_uri = committed_metadata_uri(
                    &target.resolved_address,
                    info.resource_identity.as_ref(),
                );
                self.stash_write_annotations(
                    metadata_uri,
                    pending_user_metadata.as_ref(),
                    pending_message.as_deref(),
                )
                .await?;
                Ok(WriteStep::Done(WriteResult {
                    info: object_info_from(target.resolved_address, &info),
                }))
            }
            ContinuationKind::Multipart {
                upload_id,
                total_parts,
            } => {
                let aborter = MultipartAborter {
                    transport: self.transport.clone(),
                    destination: destination.clone(),
                    upload_id: upload_id.clone(),
                    armed: true,
                };
                if results.results.len() as u32 != total_parts {
                    aborter.abort_now().await;
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "omniverse-storage-service: multipart continuation result count != redirect count",
                    ));
                }
                let mut parts = Vec::with_capacity(results.results.len());
                for (idx, result) in results.results.iter().enumerate() {
                    if !(200..300).contains(&result.status_code) {
                        aborter.abort_now().await;
                        return Err(map_redirect_status(result.status_code, idx));
                    }
                    parts.push(fo::CompletedUploadPart {
                        part_number: idx as u32,
                        headers: result
                            .captured_headers
                            .iter()
                            .map(|(name, value)| fo::Header {
                                name: name.clone(),
                                value: value.clone(),
                            })
                            .collect(),
                    });
                }
                let response = client
                    .complete_multipart_upload(fo::CompleteMultipartUploadRequest {
                        upload_id: upload_id.clone(),
                        destination_resource_address: destination,
                        parts,
                    })
                    .await;
                let response = match response {
                    Ok(response) => response,
                    Err(status) => {
                        aborter.abort_now().await;
                        return Err(map_status(status));
                    }
                };
                aborter.disarm();
                let info = require_field(
                    response.into_inner().resource_info,
                    "complete_multipart_upload.resource_info",
                )?;
                let metadata_uri = committed_metadata_uri(
                    &target.resolved_address,
                    info.resource_identity.as_ref(),
                );
                self.stash_write_annotations(
                    metadata_uri,
                    pending_user_metadata.as_ref(),
                    pending_message.as_deref(),
                )
                .await?;
                Ok(WriteStep::Done(WriteResult {
                    info: object_info_from(target.resolved_address, &info),
                }))
            }
        }
    }
}

// 4xx codes from the redirect upload are caller faults (auth, precondition,
// not-found); only 5xx / 408 / 429 are retryable. Mirrors
// `ovstorage-plugin-opendal::map_redirect_status`.
fn map_redirect_status(status: u16, index: usize) -> Error {
    if status == 401 {
        return Error::new(
            ErrorCode::AuthRequired,
            format!("omniverse-storage-service redirect upload #{index} returned HTTP 401"),
        )
        .with_context(ErrorContext::Auth {
            connection_id: ConnectionId(String::new()),
            reason: Some("omniverse_storage_service_redirect_unauthorized".into()),
            expired_at: None,
        });
    }
    let code = match status {
        403 => ErrorCode::PermissionDenied,
        404 | 410 => ErrorCode::NotFound,
        408 => ErrorCode::Transient,
        409 => ErrorCode::Conflict,
        412 => ErrorCode::PreconditionFailed,
        416 => ErrorCode::InvalidArgument,
        429 => ErrorCode::ResourceExhausted,
        500..=599 => ErrorCode::Transient,
        _ => ErrorCode::Internal,
    };
    Error::new(
        code,
        format!("omniverse-storage-service redirect upload #{index} returned HTTP {status}"),
    )
}

fn single_redirect_batch(
    target: &ResolvedTarget,
    size: u64,
    message: Option<String>,
    user_metadata: Option<ovstorage_plugin::UserMetadata>,
    props: fo::WriteRedirectProperties,
    product_token: Option<&str>,
) -> WriteRedirectBatch {
    let mut continuation = Continuation::single_redirect(
        target.resolved_address.to_string(),
        props.completion_header_names.clone(),
    );
    continuation.message = message;
    continuation.user_metadata = user_metadata.filter(|m| !m.is_empty());
    let redirect = redirect_from_props(target, size, &props, product_token);
    WriteRedirectBatch {
        continuation: continuation.encode(),
        redirects: vec![redirect],
    }
}

async fn multipart_redirect_batch(
    backend: &OmniverseStorageBackend,
    target: &ResolvedTarget,
    size: u64,
    message: Option<String>,
    user_metadata: Option<ovstorage_plugin::UserMetadata>,
    mp: fo::CreateMultipartUploadResponse,
) -> Result<WriteRedirectBatch> {
    let upload_id = mp.upload_id.clone();
    let aborter = MultipartAborter {
        transport: backend.transport.clone(),
        destination: target.resolved_address.to_string(),
        upload_id: upload_id.clone(),
        armed: true,
    };
    let result = async {
        let first_part = require_field(mp.first_part_write_redirect, "multipart.first_part")?;
        let total_parts = compute_total_parts(
            size,
            mp.minimum_size_per_part,
            mp.maximum_size_per_part,
            mp.maximum_parts_number,
        )?;
        let product_token = backend.transport.product_token();
        let mut redirects = Vec::with_capacity(total_parts as usize);
        redirects.push(part_redirect(
            target,
            size,
            &first_part,
            0,
            total_parts,
            product_token,
        ));
        if total_parts > 1 {
            let mut client = backend.transport.fileobject_client().await?;
            let response = client
                .upload_part(fo::UploadPartRequest {
                    upload_id: upload_id.clone(),
                    destination_resource_address: target.resolved_address.to_string(),
                    part_number: 1,
                    part_count: Some(total_parts - 1),
                })
                .await
                .map_err(map_status)?;
            for (offset, props) in response
                .into_inner()
                .part_write_redirects
                .into_iter()
                .enumerate()
            {
                let part_index = (offset + 1) as u32;
                redirects.push(part_redirect(
                    target,
                    size,
                    &props,
                    part_index,
                    total_parts,
                    product_token,
                ));
            }
        }
        if redirects.len() as u32 != total_parts {
            return Err(Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: multipart UploadPart returned fewer redirects than requested",
            ));
        }
        let mut continuation =
            Continuation::multipart(target.resolved_address.to_string(), upload_id, total_parts);
        continuation.message = message;
        continuation.user_metadata = user_metadata.filter(|m| !m.is_empty());
        Ok(WriteRedirectBatch {
            continuation: continuation.encode(),
            redirects,
        })
    }
    .await;
    match result {
        Ok(batch) => {
            aborter.disarm();
            Ok(batch)
        }
        Err(err) => {
            aborter.abort_now().await;
            Err(err)
        }
    }
}

/// Build the write redirect the host follows from the server's upload
/// properties. The stack product token, when the host declared one, leads its
/// `User-Agent`.
fn redirect_from_props(
    _target: &ResolvedTarget,
    size: u64,
    props: &fo::WriteRedirectProperties,
    product_token: Option<&str>,
) -> WriteRedirect {
    let method =
        match fo::UploadMethod::try_from(props.method).unwrap_or(fo::UploadMethod::Unspecified) {
            fo::UploadMethod::Post => "POST",
            _ => "PUT",
        };
    WriteRedirect {
        request: HttpRequest {
            method: method.into(),
            url: props.redirect_target_url.clone(),
            headers: ovstorage_plugin::product_identity::redirect_headers(
                product_token,
                props
                    .additional_headers
                    .iter()
                    .map(|h| (h.name.clone(), h.value.clone()))
                    .collect(),
            ),
        },
        body_source: RedirectBodySource::UserBytes {
            offset: 0,
            len: size,
        },
        result_capture: ResultCapture {
            headers: props.completion_header_names.clone(),
            body_max_bytes: 0,
        },
        expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
        scope: RedirectScope {
            physical_url_prefix: props.redirect_target_url.clone(),
            operations: AccessOps {
                write: true,
                ..Default::default()
            },
            expires_at: std::time::SystemTime::now() + std::time::Duration::from_secs(3600),
            // As on the read side: the upload headers came back from the
            // service, so their scope is not this plugin's to declare.
            credential: RedirectCredential::Unspecified,
        },
        audit_id: String::new(),
        policy_epoch: 0,
    }
}

/// Target per-part size when the server's constraints leave us
/// freedom to choose. Sits between common SDK defaults (AWS CLI
/// 8 MiB, aws-sdk-go 5 MiB) and AWS's "100 MB+ for large objects"
/// recommendation — balances per-RPC overhead against retry
/// granularity and parallelism on multi-GiB uploads.
const TARGET_PART_SIZE: u64 = 32 * 1024 * 1024;

/// Pick `total_parts` for a multipart upload of `size` bytes given
/// the server's optional constraints. Each resulting part (computed
/// later by [`part_redirect`]) must satisfy:
///
/// - sum of parts = `size` (covers the upload),
/// - per-part size `>= min` and `<= max` (where set),
/// - `total_parts <= max_parts` (where set).
///
/// Strategy: aim for parts of [`TARGET_PART_SIZE`] (clamped into the
/// server's [min, max] window), then clamp the part count into
/// [`min_parts_for_max_size`, `max_parts_allowed`] so we never
/// violate the server's caps. This avoids two anti-patterns:
/// "1 huge part" (when max is huge — bad for parallelism / retry)
/// and "many tiny parts at min" (when min is tiny — too much RPC
/// overhead on big uploads). For tight ranges like
/// `min=5, max=6`, the clamps dominate and total falls out of the
/// hard constraints (the `size=16, min=5, max=6` case, parts 6/5/5).
///
/// Inconsistent server constraints (e.g. `min > max`, or
/// `max_size * max_parts < size`) surface as `Internal` — the
/// server-issued multipart contract was unsatisfiable.
///
/// All four constraint inputs honor the proto's `optional` semantics:
/// `None` or `Some(0)` means "unconstrained".
fn compute_total_parts(
    size: u64,
    min_size_per_part: Option<u64>,
    max_size_per_part: Option<u64>,
    max_parts_number: Option<u32>,
) -> Result<u32> {
    let min = min_size_per_part.filter(|v| *v > 0);
    let max = max_size_per_part.filter(|v| *v > 0);
    let max_parts = max_parts_number.filter(|v| *v > 0);

    // Hard lower bound: enough parts so no single part exceeds max.
    let min_parts_for_max_size = match max {
        Some(max) => size.div_ceil(max).max(1),
        None => 1,
    };
    // Hard upper bound: enough headroom so every part is >= min (floor).
    let max_parts_for_min_size = match min {
        Some(min) => size / min,
        None => u64::MAX,
    };
    let max_parts_for_count = max_parts.map(u64::from).unwrap_or(u64::MAX);
    let max_parts_allowed = max_parts_for_min_size.min(max_parts_for_count);

    if min_parts_for_max_size == 0 || min_parts_for_max_size > max_parts_allowed {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "omniverse-storage-service: server's multipart constraints unsatisfiable for \
                 size={size} (min_size={min:?}, max_size={max:?}, max_parts={max_parts:?})",
            ),
        ));
    }

    // Pick a target per-part size inside the server's window, then
    // a target part count from it. The clamps below pull the count
    // back into the hard feasibility range when the target lands
    // outside (e.g. for tight `[min, max]` windows, the clamps
    // dominate and we converge on the same total a naive
    // smallest-count algorithm would have picked).
    let target_part_size = TARGET_PART_SIZE
        .max(min.unwrap_or(1))
        .min(max.unwrap_or(u64::MAX));
    let target_total = size.div_ceil(target_part_size).max(1);
    let total = target_total
        .max(min_parts_for_max_size)
        .min(max_parts_allowed);

    // The returned value fits in u32 iff `max_parts_for_count` is
    // u32-bounded (always — it's derived from a u32 proto field).
    // The only path that can produce an oversized value is when
    // `max_size` is set, `max_parts` is unset, and the upload is
    // huge (e.g. size=u64::MAX with max=1). Guard explicitly
    // rather than truncating silently on the `as u32`.
    if total > u32::MAX as u64 {
        return Err(Error::new(
            ErrorCode::Internal,
            format!(
                "omniverse-storage-service: server's multipart constraints would require more \
                 than u32::MAX parts for size={size} max_size={max:?}; cannot represent on the wire",
            ),
        ));
    }
    Ok(total as u32)
}

fn part_redirect(
    target: &ResolvedTarget,
    size: u64,
    props: &fo::WriteRedirectProperties,
    part_index: u32,
    total_parts: u32,
    product_token: Option<&str>,
) -> WriteRedirect {
    let total = total_parts as u64;
    let base = size / total;
    let remainder = size % total;
    // Balanced split: distribute the remainder as +1 across the
    // first `remainder` parts, so every part is `base` or
    // `base + 1`. The naive "ceil(size / total) for all but last,
    // last = whatever remains" approach leaves the last part
    // potentially below `minimum_size_per_part` even when
    // compute_total_parts picked a viable `total`. Example:
    // size=16, min=5, max=6 → total=3; ceil(16/3)=6 gives 6/6/4,
    // but the balanced split 6/5/5 keeps every part in [5,6].
    let idx = part_index as u64;
    let (offset, len) = if idx < remainder {
        ((base + 1) * idx, base + 1)
    } else {
        ((base + 1) * remainder + base * (idx - remainder), base)
    };
    let mut redirect = redirect_from_props(target, size, props, product_token);
    redirect.body_source = RedirectBodySource::UserBytes { offset, len };
    redirect
}

fn extract_completion_headers(names: &[String], captured: &[(String, String)]) -> Vec<fo::Header> {
    if names.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for name in names {
        let lc = name.to_ascii_lowercase();
        if let Some((_, value)) = captured
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(&lc) || k.eq_ignore_ascii_case(name))
        {
            out.push(fo::Header {
                name: name.clone(),
                value: value.clone(),
            });
        }
    }
    out
}

async fn preferred_upload_method(
    client: &mut crate::transport::FileObject,
    target: &ResolvedTarget,
    size: u64,
) -> Result<fo::UploadPreference> {
    let response = client
        .fetch_write_type_info(fo::FetchWriteTypeInfoRequest {
            destination_resource_address: target.resolved_address.to_string(),
        })
        .await
        .map_err(map_status)?;
    let intervals = response.into_inner().write_type_intervals;
    for iv in &intervals {
        if size >= iv.minimum_data_object_size && size < iv.maximum_data_object_size {
            return Ok(fo::UploadPreference::try_from(iv.preferred_upload_method)
                .unwrap_or(fo::UploadPreference::Unspecified));
        }
    }
    Ok(fo::UploadPreference::Redirect)
}

async fn body_to_chunk_stream(
    body: Body,
    size_hint: Option<u64>,
) -> Result<(
    u64,
    Pin<Box<dyn Stream<Item = Result<fo::WriteRequest>> + Send>>,
)> {
    match body {
        Body::Bytes(bytes) => {
            let size = bytes.len() as u64;
            let chunks = chunk_bytes_into_requests(bytes);
            Ok((size, futures::stream::iter(chunks).boxed()))
        }
        Body::LocalFile(path) => {
            // Probe size up front so the WriteParameters carries an
            // accurate `data_object_size` (the server uses it to pick
            // inline vs. multipart). Falls back to size_hint, then 0.
            let size = match tokio::fs::metadata(&path).await {
                Ok(meta) => meta.len(),
                Err(_) => size_hint.unwrap_or(0),
            };
            let file = tokio::fs::File::open(&path).await.map_err(|err| {
                Error::new(
                    ErrorCode::NotFound,
                    format!(
                        "omniverse-storage-service: open {} failed: {err}",
                        path.display()
                    ),
                )
            })?;
            let reader = tokio_util::io::ReaderStream::with_capacity(file, WRITE_CHUNK_SIZE);
            let request_stream = reader.map(|item| match item {
                Ok(chunk) => Ok(fo::WriteRequest {
                    write_request_type: Some(fo::write_request::WriteRequestType::Chunk(
                        fo::Chunk { chunk },
                    )),
                }),
                Err(err) => Err(Error::new(
                    ErrorCode::Transient,
                    format!("omniverse-storage-service: LocalFile read error: {err}"),
                )),
            });
            Ok((size, request_stream.boxed()))
        }
        Body::Stream(stream) => {
            let known_size = size_hint.unwrap_or(0);
            let stream = body_stream_to_request_stream(stream);
            Ok((known_size, stream))
        }
    }
}

fn chunk_bytes_into_requests(bytes: Vec<u8>) -> Vec<Result<fo::WriteRequest>> {
    if bytes.is_empty() {
        return vec![Ok(fo::WriteRequest {
            write_request_type: Some(fo::write_request::WriteRequestType::Chunk(fo::Chunk {
                chunk: Bytes::new(),
            })),
        })];
    }
    bytes
        .chunks(WRITE_CHUNK_SIZE)
        .map(|slice| {
            Ok(fo::WriteRequest {
                write_request_type: Some(fo::write_request::WriteRequestType::Chunk(fo::Chunk {
                    chunk: Bytes::copy_from_slice(slice),
                })),
            })
        })
        .collect()
}

/// Bridge a sync `BodyStream` into an async `Stream` of `WriteRequest`. The
/// iterator runs on a blocking-friendly task; chunks are forwarded one at a
/// time so peak in-flight memory stays bounded by the channel capacity.
fn body_stream_to_request_stream(
    body: BodyStream,
) -> Pin<Box<dyn Stream<Item = Result<fo::WriteRequest>> + Send>> {
    let (tx, rx) = tokio::sync::mpsc::channel::<Result<fo::WriteRequest>>(2);
    // BodyStream::next_chunk re-enters tokio via the host's FFI callback
    // (LoadedBackend::run_ffi). spawn_blocking workers inherit the calling
    // runtime context and would deadlock when the callback drives async I/O.
    // A vanilla OS thread severs that context.
    std::thread::Builder::new()
        .name("ovs-oms-body".into())
        .spawn(move || {
            ovstorage_plugin::runtime_thread::mark_runtime_thread();
            let mut iter = body;
            while let Some(item) = iter.next_chunk() {
                let msg = match item {
                    Ok(bytes) => Ok(fo::WriteRequest {
                        write_request_type: Some(fo::write_request::WriteRequestType::Chunk(
                            fo::Chunk {
                                chunk: Bytes::from(bytes),
                            },
                        )),
                    }),
                    Err(err) => Err(err),
                };
                if tx.blocking_send(msg).is_err() {
                    break;
                }
            }
        })
        .expect("ovs-oms-body thread spawn");
    ReceiverStream::new(rx).boxed()
}

/// Build the bidirectional WriteRequest stream that gets handed to
/// `FileObjectService::write`. The chunk source can fail mid-stream
/// (a `LocalFile` read error, a `BodyStream::next_chunk` error).
/// gRPC client streams have no Err variant, so we forward the first
/// source error through a oneshot channel and end the stream. The
/// caller races that receiver against the server response so it
/// never silently reports success on a partial upload.
fn build_write_request_stream(
    params: fo::WriteRequest,
    chunk_stream: Pin<Box<dyn Stream<Item = Result<fo::WriteRequest>> + Send>>,
) -> (
    impl Stream<Item = fo::WriteRequest> + Send,
    tokio::sync::oneshot::Receiver<Error>,
) {
    let (err_tx, err_rx) = tokio::sync::oneshot::channel::<Error>();
    // Box-pin the combined stream so `StreamExt::next` (which requires
    // `Self: Unpin`) can be called inside the unfold closure — the
    // `Once<async block>` half isn't Unpin on its own.
    let combined: Pin<Box<dyn Stream<Item = Result<fo::WriteRequest>> + Send>> =
        futures::stream::once(async move { Ok::<fo::WriteRequest, Error>(params) })
            .chain(chunk_stream)
            .boxed();
    let stream = futures::stream::unfold(
        (combined, Some(err_tx)),
        |(mut inner, mut err_tx)| async move {
            match inner.next().await {
                None => None,
                Some(Ok(req)) => Some((req, (inner, err_tx))),
                Some(Err(err)) => {
                    if let Some(tx) = err_tx.take() {
                        let _ = tx.send(err);
                    }
                    None
                }
            }
        },
    );
    (stream, err_rx)
}

#[cfg(test)]
mod latest_version_tests {
    //! `get_latest_version` has ONE answer, so it must not substitute another.
    //!
    //! The listing paths drop an entry whose address does not survive
    //! canonicalization and warn, because the caller still sees the rest of the
    //! page. Applying that policy here selected the newest *addressable*
    //! version instead of the newest one — the caller asked which version is
    //! latest and would be handed older bytes with nothing saying so.
    use super::*;

    /// An address that `parse_server_address` refuses: the empty segment does
    /// not survive canonicalization, so it names a different object.
    const UNADDRESSABLE: &str = "omniverse://server/team//report.usd";
    const GOOD: &str = "omniverse://server/team/report.usd";
    /// A second addressable version, so a multi-frame row can tell WHICH
    /// entry won rather than only that one did.
    const OTHER: &str = "omniverse://server/team/report.usd?versionId=2";

    fn version(address: &str, key: Option<&str>) -> ver::VersionInfo {
        ver::VersionInfo {
            resource_address: Some(address.to_string()),
            sorting_key: key.map(str::to_string),
            resource_info: None,
        }
    }

    fn frame(
        order: ver::VersionsOrder,
        items: Vec<ver::VersionInfo>,
    ) -> ver::EnumerateVersionsResponse {
        ver::EnumerateVersionsResponse {
            versions_order: order as i32,
            items,
        }
    }

    /// The premise: the fixture address really is one the parser refuses.
    #[test]
    fn the_unaddressable_fixture_is_refused() {
        parse_server_address(UNADDRESSABLE, "fixture")
            .expect_err("the fixture must be unaddressable, or every row below proves nothing");
        parse_server_address(GOOD, "fixture").expect("and the good one must be addressable");
    }

    #[test]
    fn newest_first_does_not_fall_through_to_the_second_entry() {
        let mut picker = LatestVersionPicker::new();
        picker
            .observe_frame(frame(
                ver::VersionsOrder::NewestFirst,
                vec![version(UNADDRESSABLE, None), version(GOOD, None)],
            ))
            .unwrap();
        picker
            .finish()
            .expect_err("the newest version is unusable; the second is not an answer");
    }

    #[test]
    fn oldest_first_takes_the_last_entry_not_the_last_usable_one() {
        let mut picker = LatestVersionPicker::new();
        picker
            .observe_frame(frame(
                ver::VersionsOrder::OldestFirst,
                vec![version(GOOD, None), version(UNADDRESSABLE, None)],
            ))
            .unwrap();
        picker
            .finish()
            .expect_err("the last entry is the latest, and it is unusable");
    }

    #[test]
    fn by_key_does_not_leave_a_lower_keyed_selection_in_place() {
        let mut picker = LatestVersionPicker::new();
        picker
            .observe_frame(frame(
                ver::VersionsOrder::ByKey,
                vec![
                    version(GOOD, Some("2026-01-01")),
                    version(UNADDRESSABLE, Some("2026-06-01")),
                ],
            ))
            .unwrap();
        picker
            .finish()
            .expect_err("the greatest sorting_key wins, and it is unusable");
    }

    /// Across FRAMES, not just within one — the property every test above
    /// takes on trust, because each of them calls `observe_frame` once.
    ///
    /// Each row names the mutation it exists to catch, and each was confirmed
    /// to redden this test and leave the single-frame rows green:
    ///
    /// - `NewestFirst` — deleting `self.selected.is_none() &&` makes the last
    ///   frame's first item win, i.e. an OLDER version, silently.
    /// - `OldestFirst` with an empty trailing frame — assigning
    ///   unconditionally (dropping the `if let Some`) clears the selection and
    ///   answers `NotFound` for a stream that has an answer.
    /// - `ByKey` split across frames — clearing `self.selected` per frame
    ///   answers with the greatest key of the LAST frame rather than of the
    ///   stream.
    #[test]
    fn selection_carries_across_frames() {
        for (order, frames, expected) in [
            (
                ver::VersionsOrder::NewestFirst,
                vec![vec![version(GOOD, None)], vec![version(OTHER, None)]],
                GOOD,
            ),
            (
                ver::VersionsOrder::OldestFirst,
                vec![vec![version(GOOD, None)], vec![]],
                GOOD,
            ),
            (
                ver::VersionsOrder::ByKey,
                vec![
                    vec![version(GOOD, Some("2026-06-01"))],
                    vec![version(OTHER, Some("2026-01-01"))],
                ],
                GOOD,
            ),
        ] {
            let mut picker = LatestVersionPicker::new();
            let mut short_circuited = false;
            for items in frames {
                short_circuited |= picker.observe_frame(frame(order, items)).unwrap();
            }
            // `observe_frame` returns "stop reading" so the caller can end the
            // stream early, and only `NewestFirst` can know after one frame.
            // Without this the return value is unasserted and could be
            // hard-wired to `false` with every row still green.
            assert_eq!(
                short_circuited,
                order == ver::VersionsOrder::NewestFirst,
                "{order:?} short-circuit"
            );
            let info = picker
                .finish()
                .unwrap_or_else(|e| panic!("{order:?} must answer: {}", e.message()));
            assert_eq!(info.address.as_str(), expected, "{order:?}");
        }
    }

    /// A server address the URL parser rewrites is refused here too, and by
    /// the parse-step check rather than by `canonicalize_preserves_node`:
    /// `omni://server/public/../private/secret` arrives already flattened and
    /// is a fixed point of everything the parsed form can be asked.
    ///
    /// The load-bearing line is the `parsing_preserves_node(raw)` call in
    /// `parse_server_address`; deleting it turns this test red.
    #[test]
    fn a_server_address_the_parser_rewrites_is_refused() {
        parse_server_address("omni://server/public/../private/secret", "fixture")
            .expect_err("a spelling the parser resolves elsewhere is refused");
        // And the honest spelling of the same object still parses, or the
        // refusal would have cost a working listing.
        parse_server_address("omni://server/private/secret", "fixture")
            .expect("the node it resolves to is an ordinary address");
    }

    /// An authority-less address is refused here, and this is the rule the
    /// discovered-roots filter depends on.
    ///
    /// Neither `parsing_preserves_node` nor `canonicalize_preserves_node`
    /// rejects this class on its own — the first answers the unlocatable-path
    /// arm by byte identity and `omni:team-share` is its own serialization, the
    /// second returns `true` unconditionally for it. Only the
    /// `cannot_be_a_base()` clause in this function does, which is why
    /// `factory::discover_address_space` calls this function rather than the
    /// two predicates, for both bring-up and watcher snapshots.
    ///
    /// Load-bearing line: the `url.cannot_be_a_base()` in the refusal. Deleting
    /// it turns this test red and leaves the sibling rows green.
    #[test]
    fn an_authority_less_server_address_is_refused() {
        for raw in ["omni:team-share", "omni:reader@server/team"] {
            let error = parse_server_address(raw, "fixture")
                .expect_err("an address no request can ever match is refused");
            assert_eq!(error.code(), ErrorCode::Internal, "{raw}");
        }
        parse_server_address("omni://server/team", "fixture")
            .expect("the authority-bearing spelling is an ordinary address");
    }

    /// The facts beside a pin are the pinned version's own, the address and
    /// kind are the caller's, and an entry with nothing to say leaves the facts
    /// it found in place.
    #[test]
    fn a_pinned_object_describes_the_version_it_is_pinned_to() {
        let address = Url::parse(GOOD).unwrap();
        let pin = Url::parse(OTHER).unwrap();
        let mut head = default_object_info(address.clone(), ObjectKind::Directory);
        head.etag = Some("head-etag".into());
        head.size = Some(1);

        let mut described = head.clone();
        let mut item = version(OTHER, None);
        item.resource_info = Some(fo::ResourceInfo {
            resource_identity: Some(fo::ResourceIdentity {
                encoded_identity: "version-etag".into(),
            }),
            metadata: Some(fo::Metadata {
                data_object_size: Some(2),
                last_modified_timestamp: None,
            }),
        });
        describe_pinned_version(&mut described, pin.clone(), &item);
        assert_eq!(described.address, address);
        assert_eq!(described.kind, ObjectKind::Directory);
        assert_eq!(described.etag.as_deref(), Some("version-etag"));
        assert_eq!(described.size, Some(2));
        assert_eq!(described.versioned_address.as_ref(), Some(&pin));

        let mut kept = head;
        describe_pinned_version(&mut kept, pin.clone(), &version(OTHER, None));
        assert_eq!(kept.etag.as_deref(), Some("head-etag"));
        assert_eq!(kept.size, Some(1));
        assert_eq!(kept.versioned_address.as_ref(), Some(&pin));
    }

    /// The honest cases, because a refusal that also refuses ordinary answers
    /// is worse than the substitution it replaces.
    #[test]
    fn an_addressable_winner_is_returned_under_every_order() {
        for (order, items, expected) in [
            (
                ver::VersionsOrder::NewestFirst,
                vec![version(GOOD, None), version(UNADDRESSABLE, None)],
                GOOD,
            ),
            (
                ver::VersionsOrder::OldestFirst,
                vec![version(UNADDRESSABLE, None), version(GOOD, None)],
                GOOD,
            ),
            (
                ver::VersionsOrder::ByKey,
                vec![
                    version(UNADDRESSABLE, Some("2026-01-01")),
                    version(GOOD, Some("2026-06-01")),
                ],
                GOOD,
            ),
        ] {
            let mut picker = LatestVersionPicker::new();
            picker.observe_frame(frame(order, items)).unwrap();
            let info = picker
                .finish()
                .unwrap_or_else(|e| panic!("{order:?} must answer: {}", e.message()));
            assert_eq!(info.address.as_str(), expected, "{order:?}");
            // The winner's address names one version, so it is also the pin.
            assert_eq!(
                info.versioned_address.as_ref(),
                Some(&info.address),
                "{order:?}"
            );
        }
    }
}

#[cfg(test)]
mod acl_tests {
    use super::*;
    use ovstorage_services_protos::google::protobuf::{ListValue, Value, value::Kind};

    fn list_value(strings: &[&str]) -> md::UserMetadataValue {
        let values: Vec<Value> = strings
            .iter()
            .map(|s| Value {
                kind: Some(Kind::StringValue((*s).into())),
            })
            .collect();
        md::UserMetadataValue {
            value: Some(Value {
                kind: Some(Kind::ListValue(ListValue { values })),
            }),
            etag: String::new(),
        }
    }

    #[test]
    fn read_only_grants_read() {
        let g = parse_acl_grants(&list_value(&["read"]));
        assert_eq!(
            g,
            AccessOps {
                read: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn write_grants_write_and_update_metadata() {
        let g = parse_acl_grants(&list_value(&["write"]));
        assert_eq!(
            g,
            AccessOps {
                write: true,
                update_metadata: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn admin_grants_delete() {
        let g = parse_acl_grants(&list_value(&["admin"]));
        assert_eq!(
            g,
            AccessOps {
                delete: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn full_acl_grants_everything() {
        let g = parse_acl_grants(&list_value(&["read", "write", "admin"]));
        assert_eq!(g, grant_all());
    }

    #[test]
    fn unknown_tokens_are_ignored() {
        let g = parse_acl_grants(&list_value(&["banana", "read", "moderator"]));
        assert_eq!(
            g,
            AccessOps {
                read: true,
                ..Default::default()
            }
        );
    }

    #[test]
    fn malformed_value_grants_nothing() {
        let bad = md::UserMetadataValue {
            value: Some(Value {
                kind: Some(Kind::StringValue("not-a-list".into())),
            }),
            etag: String::new(),
        };
        assert_eq!(parse_acl_grants(&bad), AccessOps::default());
    }
}

/// Storage-core publishes folder mutations under these event-type names.
/// Mirrors `provider_omnistorage` `StorageProvider.cpp:3175-3180`.
const WATCH_EVENT_TYPES: &[&str] = &[
    "omni.storage.created",
    "omni.storage.deleted",
    "omni.storage.dir_created",
    "omni.storage.dir_deleted",
];

/// One-level prefix filters: `watch_directory` refuses a recursive watch
/// before it gets here.
fn build_watch_filter_groups(prefix: &str) -> Vec<notif::FilterGroup> {
    let filter_type = notif::resource_filter::FilterType::StartsWithLazy as i32;
    WATCH_EVENT_TYPES
        .iter()
        .map(|event_type| notif::FilterGroup {
            event_type: (*event_type).to_string(),
            filters: vec![notif::ResourceFilter {
                filter_type,
                resource_id: prefix.to_string(),
            }],
        })
        .collect()
}

/// Open one `ConsumeNonDurableEvents` bidi stream with a single-shot filter
/// request. `reconnect_token` is the service's own continuity token from the
/// previous stream, or `None` for a fresh subscription.
///
/// The request carries `bearer`, captured by the caller with the principal it
/// was installed for (`DiscoveryState::bearer_with_principal`), rather than
/// whatever the live cell holds when the request leaves. A token is therefore
/// only ever presented with the bearer the caller checked it against.
async fn open_watch_stream(
    transport: &OmniverseStorageTransport,
    filter_groups: Vec<notif::FilterGroup>,
    reconnect_token: Option<String>,
    bearer: Option<&str>,
) -> Result<tonic::Streaming<notif::ConsumeNonDurableEventsResponse>> {
    let pinned = crate::auth::DiscoveryState::new(transport.auth_state().client_name());
    if let Some(bearer) = bearer {
        pinned.install_tokens(bearer.to_owned(), None, None).await;
    }
    let mut client = transport
        .probe_with_state(pinned)
        .event_consumer_client()
        .await?;
    let request_msg = notif::ConsumeNonDurableEventsRequest {
        filter_groups,
        reconnect_token,
        // Single-shot filter request: we never refilter mid-stream, so there
        // are no previous filter groups to invalidate.
        previous_filter_groups: Vec::new(),
    };
    // Bidi streaming: single-shot filter request, then read events.
    // Storage-core supports refilter mid-stream by sending more
    // ConsumeNonDurableEventsRequest frames; we don't refilter here.
    let request_stream = futures::stream::once(async move { request_msg });
    let response = client
        .consume_non_durable_events(request_stream)
        .await
        .map_err(map_status)?;
    Ok(response.into_inner())
}

/// How many times the bridge re-opens the subscription after a loss before
/// it gives up and surfaces the failure.
const WATCH_RECONNECT_ATTEMPTS: u32 = 5;

/// The longest a watch spends backing off before it gives up: the sum of its
/// `250 ms × n` reconnect delays. A stream that stayed open longer than this
/// was not part of a failing streak.
const WATCH_RECONNECT_BUDGET: std::time::Duration = std::time::Duration::from_millis(
    250 * (WATCH_RECONNECT_ATTEMPTS as u64) * (WATCH_RECONNECT_ATTEMPTS as u64 + 1) / 2,
);

/// How long a watch waits for a replacement stream on a new bearer before it
/// stays on the stream it has. The old stream keeps delivering meanwhile, so
/// the bound only limits how long a hung open delays the move.
const WATCH_REPLACEMENT_OPEN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// The text the broker's own consumer cancel carries. The service reports that
/// cancel as `Internal`, a code it also uses for faults no reconnect fixes.
const BROKER_CANCEL_PHRASE: &str = "The broker cancelled this stream's consumer";

/// Whether a loss is the broker cancelling the stream's consumer and asking
/// for a reconnect. Only an `Internal` carrying the broker's phrase matches.
fn watch_loss_is_broker_cancel(error: &Error) -> bool {
    error.code() == ErrorCode::Internal && error.message().contains(BROKER_CANCEL_PHRASE)
}

/// Whether a stream loss is worth re-subscribing over. Transient and
/// capacity faults and a broker cancel are; anything else (denied, invalid,
/// cancelled, any other internal fault) ends the watch with that error.
fn watch_loss_is_recoverable(error: &Error) -> bool {
    error.code().retryable() || watch_loss_is_broker_cancel(error)
}

/// End the folder's watch: log the end once, then deliver `error` to every
/// subscriber as its stream's last item, so no later watch attaches to it. The
/// log comes first, so a caller that reads its stream to the end and then the
/// log finds the WARN. When every subscriber already dropped its stream they
/// ended the watch themselves, so nothing is logged.
fn end_watch(subscribers: &WatchSubscribers, prefix: &Url, error: Error) {
    let code = error.code();
    subscribers.end(error, || {
        tracing::warn!(
            target: "ovstorage::services_client",
            prefix = %RedactedUrl(prefix),
            code = ?code,
            "omniverse-storage-service: directory watch ended; re-open it and re-list",
        );
    });
}

/// Whether a re-subscribe failure means the service refused the reconnect
/// token itself, so continuity is lost but a fresh subscription may succeed.
fn reconnect_token_was_refused(error: &Error) -> bool {
    matches!(
        error.code(),
        ErrorCode::InvalidArgument | ErrorCode::NotFound | ErrorCode::PreconditionFailed
    )
}

/// Whether a loss on a stream opened at bearer generation `opened_generation`
/// is worth re-subscribing over. A refused bearer is worth it once a newer one
/// has been installed, because the stream carried the one it was opened with.
fn watch_stream_loss_is_recoverable(
    error: &Error,
    auth: &crate::auth::DiscoveryState,
    opened_generation: u64,
) -> bool {
    watch_loss_is_recoverable(error)
        || (error.code() == ErrorCode::AuthRequired && auth.generation() != opened_generation)
}

/// Open the stream that continues a watch on `bearer`, presenting
/// `reconnect_token` first. Returns the stream and whether it resumed; `false`
/// means the stream is a fresh subscription, because no token was given or the
/// service refused it. Each open is bounded by `open_timeout` when one is given.
async fn open_watch_stream_resuming(
    transport: &OmniverseStorageTransport,
    filter_groups: &[notif::FilterGroup],
    reconnect_token: Option<String>,
    bearer: Option<&str>,
    open_timeout: Option<std::time::Duration>,
) -> Result<(
    tonic::Streaming<notif::ConsumeNonDurableEventsResponse>,
    bool,
)> {
    let open = |token| {
        open_watch_stream_within(
            transport,
            filter_groups.to_vec(),
            token,
            bearer,
            open_timeout,
        )
    };
    let Some(reconnect_token) = reconnect_token else {
        return open(None).await.map(|stream| (stream, false));
    };
    match open(Some(reconnect_token)).await {
        Ok(stream) => Ok((stream, true)),
        Err(error) if reconnect_token_was_refused(&error) => {
            open(None).await.map(|stream| (stream, false))
        }
        Err(error) => Err(error),
    }
}

/// [`open_watch_stream`], bounded by `open_timeout` when one is given.
async fn open_watch_stream_within(
    transport: &OmniverseStorageTransport,
    filter_groups: Vec<notif::FilterGroup>,
    reconnect_token: Option<String>,
    bearer: Option<&str>,
    open_timeout: Option<std::time::Duration>,
) -> Result<tonic::Streaming<notif::ConsumeNonDurableEventsResponse>> {
    let opening = open_watch_stream(transport, filter_groups, reconnect_token, bearer);
    match open_timeout {
        None => opening.await,
        Some(limit) => tokio::time::timeout(limit, opening)
            .await
            .unwrap_or_else(|_| Err(replacement_timeout())),
    }
}

fn replacement_timeout() -> Error {
    Error::new(
        ErrorCode::Transient,
        "omniverse-storage-service: the replacement event stream did not open in time",
    )
}

/// Deliver one frame's events to the consumer and keep its reconnect token.
/// `false` means the bridge must stop: the folder's watch has ended, or an
/// event could not be mapped and the watch has been ended with it.
fn deliver_watch_frame(
    subscribers: &WatchSubscribers,
    prefix: &Url,
    frame: notif::ConsumeNonDurableEventsResponse,
    reconnect_token: &mut Option<String>,
) -> bool {
    if !frame.reconnect_token.is_empty() {
        *reconnect_token = Some(frame.reconnect_token);
    }
    for event in frame.events {
        match convert_notification_event(prefix, event) {
            Ok(Some(change)) => {
                if !subscribers.send(&Ok(change)) {
                    return false;
                }
            }
            Ok(None) => {}
            Err(err) => {
                end_watch(subscribers, prefix, err);
                return false;
            }
        }
    }
    true
}

/// Drive one folder's ConsumeNonDurableEvents stream and fan its events out
/// to every watch of that folder. It runs as a task on the runtime that opened
/// the watch, so a folder costs no thread of its own, however many watches it
/// has.
///
/// The bridge owns the service's `reconnect_token`. When the transport drops
/// the stream with a recoverable fault it re-subscribes with the last token it
/// saw, so the subscription continues without a gap the consumer can see.
/// When no token is available or the token is refused, the bridge yields one
/// `Lapsed` and re-subscribes fresh, because changes may have gone unobserved
/// in between. A transient failure opening a replacement keeps the private
/// token for the next attempt. Repeated failures end the stream with the last
/// error rather than spinning. A broker cancel that asks for a reconnect takes
/// the same path as a transient fault.
///
/// A stream keeps the bearer it was opened with, so the bridge records the
/// auth state's generation for each stream it opens. When a new bearer is
/// installed it moves make-before-break: it opens a replacement on the new
/// bearer with its latest token, which names the service-side queue both
/// streams consume from. Until the replacement is open it keeps reading and
/// delivering the old stream, then takes what the old stream already holds and
/// drops it. A refused token makes the replacement a fresh subscription and
/// yields one `Lapsed`. A token issued to one principal's subscription is never
/// offered on another principal's bearer. When the new bearer has another
/// [`BearerIdentity`] than the one the folder is registered under, the bridge
/// either resumes its own subscription, which then serves only the watches it
/// already has, or moves its watches onto the folder's stream for the new
/// identity, joined through the hub, and stops (see `reopen_folder` and
/// `move_watches`). While no token is held the move waits for the next
/// frame. When no replacement opens,
/// the old stream stays, and its later `AuthRequired` end is re-subscribed like
/// a transient fault; `AuthRequired` on a stream whose bearer is still current
/// ends the watch.
///
/// A failure streak is broken by a frame, or by a stream that stayed open
/// longer than the whole reconnect budget, from its open to the moment it
/// reported its end. The service cancels a quiet
/// folder's stream every few tens of seconds without ever sending it a frame,
/// and that must not add up to the end of the watch. A server that cancels a
/// stream as soon as it opens still ends the watch after
/// `WATCH_RECONNECT_ATTEMPTS`.
///
/// Every end the bridge chooses delivers one `Err` to every subscriber as its
/// last item and logs one WARN naming the redacted prefix and the error code.
/// Dropping the folder's last subscription stops the bridge and closes its
/// server stream.
async fn folder_bridge(stream: FolderStream, sender: Arc<WatchSubscribers>, link: HubLink) {
    let FolderStream {
        prefix,
        transport,
        filter_groups,
        server_stream,
        opened_generation,
    } = stream;
    {
        let auth = transport.auth_state().clone();
        let mut server_stream = server_stream;
        let mut opened_generation = opened_generation;
        // The principal the subscription behind `reconnect_token` was opened
        // for: the slot's, until a fresh subscription opens under another.
        let mut token_principal = link.identity.principal;
        // The newest generation a move has been attempted for, so a
        // failed replacement is not retried until the next install.
        let mut moved_generation = opened_generation;
        let mut reconnect_token: Option<String> = None;
        let mut consecutive_failures: u32 = 0;
        let mut stream_opened_at = Some(tokio::time::Instant::now());
        loop {
            let next = tokio::select! {
                biased;
                // Without a token a replacement could not resume where
                // this stream is, so the move waits for the next frame.
                generation = auth.generation_changed(moved_generation),
                    if reconnect_token.is_some() =>
                {
                    moved_generation = generation;
                    let (bearer, identity) = auth.bearer_with_identity();
                    let replacement = reopen_folder(
                        &link,
                        &prefix,
                        &transport,
                        &filter_groups,
                        reconnect_token.clone(),
                        token_principal,
                        (bearer, identity, generation),
                        Some(WATCH_REPLACEMENT_OPEN_TIMEOUT),
                    );
                    tokio::pin!(replacement);
                    // The old stream still receives its share of the
                    // queue until the replacement is open.
                    let mut old_end = None;
                    let opened = loop {
                        tokio::select! {
                            biased;
                            opened = &mut replacement => break opened,
                            message = server_stream.message(), if old_end.is_none() => {
                                match message {
                                    Ok(Some(frame)) => {
                                        consecutive_failures = 0;
                                        if !deliver_watch_frame(
                                            &sender,
                                            &prefix,
                                            frame,
                                            &mut reconnect_token,
                                        ) {
                                            return;
                                        }
                                    }
                                    ended => {
                                        old_end = Some((ended, tokio::time::Instant::now()));
                                    }
                                }
                            }
                        }
                    };
                    match opened {
                        Ok(Reopened::Joined(subscription)) => {
                            drain_ready_frames(
                                &mut server_stream,
                                &sender,
                                &prefix,
                                &mut reconnect_token,
                            );
                            match move_watches(&sender, subscription) {
                                Moved::Out => return,
                                // The watches could not move, so this stream
                                // stays.
                                Moved::Stayed => old_end,
                            }
                        }
                        Ok(Reopened::Own(stream, resumed)) => {
                            // Take what already reached the old stream.
                            while old_end.is_none() {
                                match server_stream.message().now_or_never() {
                                    Some(Ok(Some(frame))) => {
                                        consecutive_failures = 0;
                                        if !deliver_watch_frame(
                                            &sender,
                                            &prefix,
                                            frame,
                                            &mut reconnect_token,
                                        ) {
                                            return;
                                        }
                                    }
                                    Some(ended) => {
                                        old_end = Some((ended, tokio::time::Instant::now()));
                                    }
                                    None => break,
                                }
                            }
                            server_stream = *stream;
                            stream_opened_at = Some(tokio::time::Instant::now());
                            opened_generation = generation;
                            if !resumed {
                                token_principal = identity.principal;
                                reconnect_token = None;
                                if !sender
                                    .send(&Ok(BackendChangeEvent::Lapsed { since: None }))
                                {
                                    return;
                                }
                            }
                            None
                        }
                        Err(error) => {
                            tracing::debug!(
                                target: "ovstorage::services_client",
                                prefix = %RedactedUrl(&prefix),
                                code = ?error.code(),
                                "omniverse-storage-service: directory watch stays on its \
                                 previous bearer; no replacement stream opened",
                            );
                            // An old stream that ended meanwhile is a loss.
                            old_end
                        }
                    }
                }
                message = server_stream.message() => {
                    Some((message, tokio::time::Instant::now()))
                }
            };
            // `ended_at` is when the stream reported its end, which a bearer
            // move can learn of long before it gives up on the replacement.
            let Some((next, ended_at)) = next else {
                continue;
            };
            let loss = match next {
                Ok(Some(frame)) => {
                    consecutive_failures = 0;
                    if !deliver_watch_frame(&sender, &prefix, frame, &mut reconnect_token) {
                        return;
                    }
                    continue;
                }
                // A clean close is a continuity loss the service chose;
                // nothing says the subscription may not be reopened.
                Ok(None) => None,
                Err(status) => Some(map_status(status)),
            };
            // A stream that outlived the whole reconnect budget was healthy,
            // so its end starts a new streak. Measured once per stream: failed
            // re-opens after it still count.
            if stream_opened_at
                .take()
                .is_some_and(|opened| ended_at.duration_since(opened) > WATCH_RECONNECT_BUDGET)
            {
                consecutive_failures = 0;
            }
            if let Some(error) = loss.as_ref()
                && !watch_stream_loss_is_recoverable(error, &auth, opened_generation)
            {
                end_watch(&sender, &prefix, error.clone());
                return;
            }
            consecutive_failures += 1;
            if consecutive_failures > WATCH_RECONNECT_ATTEMPTS {
                end_watch(
                    &sender,
                    &prefix,
                    loss.unwrap_or_else(|| {
                        Error::new(
                            ErrorCode::Transient,
                            "omniverse-storage-service: the event stream kept closing \
                             before delivering a frame",
                        )
                    }),
                );
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(
                250 * u64::from(consecutive_failures),
            ))
            .await;
            // A reconnect token is owned by this bridge, not exposed
            // to callers. It can preserve continuity after either a
            // transport fault or a clean service close.
            let generation = auth.generation();
            let (bearer, identity) = auth.bearer_with_identity();
            let offered = reconnect_token.take();
            match reopen_folder(
                &link,
                &prefix,
                &transport,
                &filter_groups,
                offered.clone(),
                token_principal,
                (bearer, identity, generation),
                None,
            )
            .await
            {
                Ok(Reopened::Joined(subscription)) => match move_watches(&sender, subscription) {
                    Moved::Out => return,
                    // The watches could not move: a loss like any other,
                    // so the next attempt reopens.
                    Moved::Stayed => continue,
                },
                Ok(Reopened::Own(stream, resumed)) => {
                    server_stream = *stream;
                    stream_opened_at = Some(tokio::time::Instant::now());
                    opened_generation = generation;
                    moved_generation = moved_generation.max(generation);
                    if resumed {
                        // The resumed stream has delivered nothing past
                        // the token yet, so it still names this watch.
                        reconnect_token = offered;
                    } else {
                        token_principal = identity.principal;
                        // A fresh subscription is a gap the consumer
                        // must hear about.
                        if !sender.send(&Ok(BackendChangeEvent::Lapsed { since: None })) {
                            return;
                        }
                    }
                }
                Err(error) if watch_stream_loss_is_recoverable(&error, &auth, generation) => {
                    // A transient failure did not establish whether the
                    // token is stale, so it is offered again next time.
                    reconnect_token = offered;
                    continue;
                }
                Err(error) => {
                    end_watch(&sender, &prefix, error);
                    return;
                }
            }
        }
    }
}

/// How a bridge continues its folder's watches on a new stream.
enum Reopened {
    /// A stream of the bridge's own, and whether it resumed the subscription.
    Own(
        Box<tonic::Streaming<notif::ConsumeNonDurableEventsResponse>>,
        bool,
    ),
    /// A subscription to the folder's stream for the bearer's new identity,
    /// joined through the hub. The bridge moves its watches onto that stream
    /// with `move_watches` and stops.
    Joined(WatchSubscription),
}

/// Continue a folder's watches on `bearer`, whose identity is `identity`.
///
/// Under the identity the folder is registered under, the bridge reopens its
/// own stream, resuming with `reconnect_token` when it can. Under another
/// identity it only resumes: a token is offered when the bearer's principal is
/// `token_principal`, the one the token's subscription was opened for, and a resumed stream keeps serving the watches it already
/// has but is never registered for the new identity, so no new watch joins a
/// subscription the service did not open for its bearer. When it cannot
/// resume, the watches join the folder's stream for the new identity through
/// the hub, exactly as a new watch under that bearer would: the service
/// authorizes that open, and the folder keeps one shared stream per identity.
/// That stream is never the bridge's own, because the bridge's folder is
/// registered under another identity.
#[allow(clippy::too_many_arguments)]
async fn reopen_folder(
    link: &HubLink,
    prefix: &Url,
    transport: &OmniverseStorageTransport,
    filter_groups: &[notif::FilterGroup],
    reconnect_token: Option<String>,
    token_principal: u64,
    (bearer, identity, generation): (Option<String>, BearerIdentity, u64),
    open_timeout: Option<std::time::Duration>,
) -> Result<Reopened> {
    if identity == link.identity {
        return open_watch_stream_resuming(
            transport,
            filter_groups,
            reconnect_token,
            bearer.as_deref(),
            open_timeout,
        )
        .await
        .map(|(stream, resumed)| Reopened::Own(Box::new(stream), resumed));
    }
    if let Some(token) = reconnect_token.filter(|_| identity.principal == token_principal) {
        match open_watch_stream_within(
            transport,
            filter_groups.to_vec(),
            Some(token),
            bearer.as_deref(),
            open_timeout,
        )
        .await
        {
            Ok(stream) => return Ok(Reopened::Own(Box::new(stream), true)),
            Err(error) if reconnect_token_was_refused(&error) => {}
            Err(error) => return Err(error),
        }
    }
    // With the connection's hub gone there is nothing to share with or
    // register in, so the bridge opens a fresh stream of its own.
    let Some(state) = link.hub.upgrade() else {
        return open_watch_stream_within(
            transport,
            filter_groups.to_vec(),
            None,
            bearer.as_deref(),
            open_timeout,
        )
        .await
        .map(|stream| Reopened::Own(Box::new(stream), false));
    };
    let open = {
        let prefix = prefix.clone();
        let transport = transport.clone();
        let filter_groups = filter_groups.to_vec();
        move || {
            let (prefix, transport, filter_groups, bearer) = (
                prefix.clone(),
                transport.clone(),
                filter_groups.clone(),
                bearer.clone(),
            );
            async move {
                let server_stream =
                    open_watch_stream(&transport, filter_groups.clone(), None, bearer.as_deref())
                        .await?;
                Ok(FolderStream {
                    prefix,
                    transport,
                    filter_groups,
                    server_stream,
                    opened_generation: generation,
                })
            }
        }
    };
    let joining = hub_watch(&state, link.folder.clone(), identity, open);
    let subscription = match open_timeout {
        None => joining.await,
        Some(limit) => tokio::time::timeout(limit, joining)
            .await
            .unwrap_or_else(|_| Err(replacement_timeout())),
    }?;
    Ok(Reopened::Joined(subscription))
}

/// Deliver what already reached `server_stream` without waiting for more.
fn drain_ready_frames(
    server_stream: &mut tonic::Streaming<notif::ConsumeNonDurableEventsResponse>,
    sender: &WatchSubscribers,
    prefix: &Url,
    reconnect_token: &mut Option<String>,
) {
    while let Some(Ok(Some(frame))) = server_stream.message().now_or_never() {
        if !deliver_watch_frame(sender, prefix, frame, reconnect_token) {
            return;
        }
    }
}

/// Where `move_watches` left a bridge's watches.
enum Moved {
    /// On the joined folder's stream. The bridge's folder is retired, and the
    /// bridge stops.
    Out,
    /// Nowhere new: the joined folder had itself moved its watches into the
    /// bridge's folder, or retired without them, so the bridge keeps serving
    /// them.
    Stayed,
}

/// Move every watch of the bridge's folder `from` onto the folder `joined` is
/// attached to, and retire `from`.
///
/// Each moved watch receives one `Lapsed`, then what reached `joined` since
/// it attached, then everything the joined folder delivers. Its ownership
/// moves with it, so it owns the folder it now hears from and nothing else:
/// no task forwards between the two folders, and `from`, which no watch owns
/// any more, is dropped and leaves the hub. A retired folder refuses new
/// watches, so a watch arriving for its slot opens a fresh stream, and a
/// watch it held never comes back to it. When the joined folder has ended, the
/// moved watches end with it.
fn move_watches(from: &WatchSubscribers, joined: WatchSubscription) -> Moved {
    let WatchSubscription {
        mut receiver,
        owner,
    } = joined;
    // Dropped only after every subscriber lock is released: dropping a folder
    // takes the hub lock.
    let mut released: Vec<Arc<FolderWatch>> = Vec::new();
    let moved = loop {
        // Where the joined subscription is attached now: a folder that retired
        // since it attached moved it, with its other watches, to its target.
        let target = Arc::clone(&lock_owner(&owner));
        if std::ptr::eq(Arc::as_ptr(&target.subscribers), from) {
            released.push(target);
            break Moved::Stayed;
        }
        let Some((mut source, mut destination)) = lock_pair(from, &target.subscribers) else {
            // `target` retired after the read above. A retiring folder hands
            // every watch it holds to its target before it releases its lock,
            // so the subscription now names that target; one that still names
            // `target` was never among its watches, and there is nothing to
            // join.
            let moved_on = !Arc::ptr_eq(&lock_owner(&owner), &target);
            released.push(target);
            if moved_on {
                continue;
            }
            break Moved::Stayed;
        };
        source.retired = true;
        let watches = std::mem::take(&mut source.senders);
        let lapsed = Ok(BackendChangeEvent::Lapsed { since: None });
        // What the joined folder delivered since the subscription attached,
        // the folder's end included, in order. Nothing more can arrive while
        // its lock is held.
        let mut caught_up = vec![lapsed];
        while let Ok(item) = receiver.try_recv() {
            caught_up.push(item);
        }
        if let Some(error) = destination.ended.clone()
            && !caught_up.iter().any(Result::is_err)
        {
            caught_up.push(Err(error));
        }
        let ended = destination.ended.is_some();
        let joined_owner = Arc::downgrade(&owner);
        destination
            .senders
            .retain(|watch| !watch.owner.ptr_eq(&joined_owner));
        for watch in watches {
            if !caught_up
                .iter()
                .all(|item| watch.sender.send(item.clone()).is_ok())
            {
                continue;
            }
            if let Some(watch_owner) = watch.owner.upgrade() {
                released.push(std::mem::replace(
                    &mut *lock_owner(&watch_owner),
                    Arc::clone(&target),
                ));
            }
            if !ended {
                destination.senders.push(watch);
            }
        }
        drop((source, destination));
        released.push(target);
        break Moved::Out;
    };
    drop(receiver);
    drop(owner);
    drop(released);
    moved
}

/// Lock two folders' subscriber states in address order, so two folders
/// moving into each other at once cannot deadlock. `None` when `to` has
/// retired: its watches moved on, and the caller reads where.
fn lock_pair<'a>(
    from: &'a WatchSubscribers,
    to: &'a WatchSubscribers,
) -> Option<(
    std::sync::MutexGuard<'a, SubscriberState>,
    std::sync::MutexGuard<'a, SubscriberState>,
)> {
    let (source, destination) = if std::ptr::from_ref(from) < std::ptr::from_ref(to) {
        let source = from.lock();
        (source, to.lock())
    } else {
        let destination = to.lock();
        (from.lock(), destination)
    };
    (!destination.retired).then_some((source, destination))
}

/// A folder's server stream as its open left it, before a bridge drives it.
struct FolderStream {
    prefix: Url,
    transport: OmniverseStorageTransport,
    filter_groups: Vec<notif::FilterGroup>,
    server_stream: tonic::Streaming<notif::ConsumeNonDurableEventsResponse>,
    opened_generation: u64,
}

/// An open of a folder's stream that every watch arriving while it runs
/// shares, success or failure.
type FolderOpen =
    futures::future::Shared<futures::future::BoxFuture<'static, Result<Arc<FolderWatch>>>>;

/// A folder and the bearer identity its stream is authorized for.
type SlotKey = (String, BearerIdentity);

/// One connection's folder watches, one shared stream per folder and bearer
/// identity.
///
/// A folder's stream was authorized for the bearer that opened it, so a watch
/// joins it only when its own bearer has the same [`BearerIdentity`]: one
/// installed for the same principal, from a credential of the same origin, as
/// far as the auth state can prove. A watch under any other identity shares
/// or opens that identity's stream, which the service authorizes. A folder
/// stays registered under the identity it was opened for. When its bearer
/// changes identity it either resumes its own subscription, which then serves
/// only the watches it already has, or moves those watches onto the stream for
/// the new identity and retires (see `folder_bridge`); a retired folder takes
/// no new watch and leaves the hub once its watches have moved.
///
/// A slot exists while its folder is opening or has a subscriber: an open that
/// fails or is abandoned removes it, and so does the folder's last
/// subscription, so the registry holds only live folders and every lookup is
/// one map access. An open is a task on the runtime of the watch that started
/// it, which owns the request and hands waiters only its result. It is
/// cancelled when its last waiter leaves before it finishes and when the hub
/// is dropped, so a stalled open never outlives the watches waiting on it or
/// the connection, and a later watch never resumes one. The lock is never held
/// across an `.await`, and an open that hangs delays only the watches of its
/// own folder. Nothing is spawned and no folder, open task or waiter is
/// dropped while the lock is held, because each of those can take it: a task
/// a shutting-down runtime refuses is dropped on the spawning thread.
#[derive(Default)]
struct WatchHub {
    state: Arc<std::sync::Mutex<HubState>>,
}

impl Drop for WatchHub {
    fn drop(&mut self) {
        lock_hub(&self.state).closed.cancel();
    }
}

#[derive(Default)]
struct HubState {
    /// Names each open, so the open's completion updates only its own slot.
    next_open: u64,
    folders: std::collections::HashMap<SlotKey, FolderSlot>,
    /// Cancelled when the hub is dropped, which cancels every open in flight.
    closed: CancellationToken,
}

struct FolderSlot {
    /// The folder's live watch. Held weakly: its subscriptions own it.
    live: std::sync::Weak<FolderWatch>,
    /// The open in flight, which watches arriving meanwhile share.
    opening: Option<FolderOpening>,
}

struct FolderOpening {
    id: u64,
    shared: FolderOpen,
    cancel: CancellationToken,
    /// The watches awaiting `shared`. The last to leave before it finishes
    /// cancels it.
    waiters: usize,
}

fn lock_hub(state: &std::sync::Mutex<HubState>) -> std::sync::MutexGuard<'_, HubState> {
    state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl WatchHub {
    /// Attach a watch to the folder `key` under `identity`; see [`hub_watch`].
    async fn watch<F>(
        &self,
        key: String,
        identity: BearerIdentity,
        open: impl FnMut() -> F,
    ) -> Result<WatchSubscription>
    where
        F: std::future::Future<Output = Result<FolderStream>> + Send + 'static,
    {
        hub_watch(&self.state, key, identity, open).await
    }
}

/// Attach a watch to the folder `key` under `identity`, sharing that
/// identity's live stream or open in flight, or start an open made by `open`.
///
/// A folder is attachable until it ends or retires. An ended folder hands a
/// watch that shared its open its end; a retired one moved its watches to
/// another identity's stream, which this watch's bearer did not open, so the
/// watch looks the slot up again, which then opens a fresh stream.
async fn hub_watch<F>(
    state: &Arc<std::sync::Mutex<HubState>>,
    key: String,
    identity: BearerIdentity,
    mut open: impl FnMut() -> F,
) -> Result<WatchSubscription>
where
    F: std::future::Future<Output = Result<FolderStream>> + Send + 'static,
{
    let key = (key, identity);
    loop {
        if let Some(subscription) = hub_attach(state, &key, &mut open).await? {
            return Ok(subscription);
        }
    }
}

/// One lookup of `key` for [`hub_watch`]: `None` when the folder its open
/// produced retired before this watch could attach.
async fn hub_attach<F>(
    state: &Arc<std::sync::Mutex<HubState>>,
    key: &SlotKey,
    open: &mut impl FnMut() -> F,
) -> Result<Option<WatchSubscription>>
where
    F: std::future::Future<Output = Result<FolderStream>> + Send + 'static,
{
    let key = key.clone();
    // Released only after the lock: dropping a folder takes the lock.
    let joined;
    // Spawned only after the lock: a refused task is dropped on this thread,
    // and dropping it takes the lock.
    let mut launch = None;
    let waiting = {
        let mut hub = lock_hub(state);
        let id = hub.next_open;
        hub.next_open += 1;
        let closed = hub.closed.clone();
        let slot = hub
            .folders
            .entry(key.clone())
            .or_insert_with(|| FolderSlot {
                live: std::sync::Weak::new(),
                opening: None,
            });
        joined = slot.live.upgrade();
        match joined.as_ref().and_then(FolderWatch::attach) {
            Some(subscription) => Err(subscription),
            None => {
                let opening = slot.opening.get_or_insert_with(|| {
                    let cancel = closed.child_token();
                    let (shared, task) =
                        open_folder(state, key.clone(), id, cancel.clone(), open());
                    launch = Some(task);
                    FolderOpening {
                        id,
                        shared,
                        cancel,
                        waiters: 0,
                    }
                });
                opening.waiters += 1;
                Ok((
                    opening.shared.clone(),
                    OpenWaiter {
                        hub: Arc::downgrade(state),
                        key,
                        id: opening.id,
                    },
                ))
            }
        }
    };
    if let Some(task) = launch {
        task.spawn();
    }
    let (shared, waiter) = match waiting {
        Err(subscription) => {
            if let Some(folder) = &joined {
                folder.start();
            }
            return Ok(Some(subscription));
        }
        Ok(waiting) => waiting,
    };
    drop(joined);
    let folder = shared.await;
    drop(waiter);
    let folder = folder?;
    let subscription = folder.attach_opened();
    folder.start();
    Ok(subscription)
}

/// One watch waiting on a folder's open. Leaving it, by finishing or by being
/// cancelled, counts the watch out; the last one out of an open that has not
/// finished cancels it and frees the slot for a fresh open.
struct OpenWaiter {
    hub: std::sync::Weak<std::sync::Mutex<HubState>>,
    key: SlotKey,
    id: u64,
}

impl Drop for OpenWaiter {
    fn drop(&mut self) {
        let Some(state) = self.hub.upgrade() else {
            return;
        };
        let mut hub = lock_hub(&state);
        let Some(slot) = hub.folders.get_mut(&self.key) else {
            return;
        };
        let Some(opening) = slot
            .opening
            .as_mut()
            .filter(|opening| opening.id == self.id)
        else {
            return;
        };
        opening.waiters -= 1;
        if opening.waiters == 0 {
            opening.cancel.cancel();
            slot.opening = None;
            if slot.live.strong_count() == 0 {
                hub.folders.remove(&self.key);
            }
        }
    }
}

/// The open of a folder's stream, made but not yet spawned: the hub spawns it
/// once its lock is released.
struct OpenTask {
    runtime: tokio::runtime::Handle,
    task: futures::future::BoxFuture<'static, ()>,
}

impl OpenTask {
    fn spawn(self) {
        // A runtime that is shutting down drops the task here, which frees
        // the slot and tells the waiters the open was cancelled.
        drop(self.runtime.spawn(self.task));
    }
}

/// The open of folder `key`, as a task on the current runtime that owns the
/// request and publishes only its result. On completion it records its folder
/// in its slot, or on failure drops the slot, before any waiter resumes, so a
/// watch arriving after a failure starts a fresh open. A task that stops
/// without finishing, because `cancel` fired, its runtime shut down or the
/// runtime refused it, frees the slot the same way, and its waiters get
/// `Cancelled`. The caller spawns the returned task after releasing the hub
/// lock.
fn open_folder(
    state: &Arc<std::sync::Mutex<HubState>>,
    key: SlotKey,
    id: u64,
    cancel: CancellationToken,
    open: impl std::future::Future<Output = Result<FolderStream>> + Send + 'static,
) -> (FolderOpen, OpenTask) {
    let hub = Arc::downgrade(state);
    let runtime = tokio::runtime::Handle::current();
    let bridge_runtime = runtime.clone();
    let (sender, receiver) = tokio::sync::oneshot::channel();
    let unfinished = UnfinishedOpen {
        hub: hub.clone(),
        key: key.clone(),
        id,
    };
    let task = async move {
        let _unfinished = unfinished;
        let opened = tokio::select! {
            biased;
            () = cancel.cancelled() => Err(Error::new(
                ErrorCode::Cancelled,
                "omniverse-storage-service: the directory watch's open was abandoned",
            )),
            opened = open => opened.map(|stream| {
                FolderWatch::new(stream, hub.clone(), key.clone(), bridge_runtime)
            }),
        };
        if let Some(state) = hub.upgrade() {
            let mut hub = lock_hub(&state);
            if let Some(slot) = hub.folders.get_mut(&key)
                && slot
                    .opening
                    .as_ref()
                    .is_some_and(|opening| opening.id == id)
            {
                slot.opening = None;
                match &opened {
                    Ok(folder) => slot.live = Arc::downgrade(folder),
                    Err(_) if slot.live.strong_count() == 0 => {
                        hub.folders.remove(&key);
                    }
                    Err(_) => {}
                }
            }
        }
        // A folder nobody waits on any more is dropped here, closing its stream.
        let _ = sender.send(opened);
    }
    .boxed();
    let shared = async move {
        receiver.await.unwrap_or_else(|_| {
            Err(Error::new(
                ErrorCode::Cancelled,
                "omniverse-storage-service: the runtime opening the directory watch shut down",
            ))
        })
    }
    .boxed()
    .shared();
    (shared, OpenTask { runtime, task })
}

/// Held by an open's task: a task dropped before it finishes frees its slot.
struct UnfinishedOpen {
    hub: std::sync::Weak<std::sync::Mutex<HubState>>,
    key: SlotKey,
    id: u64,
}

impl Drop for UnfinishedOpen {
    fn drop(&mut self) {
        let Some(state) = self.hub.upgrade() else {
            return;
        };
        let mut hub = lock_hub(&state);
        let Some(slot) = hub.folders.get_mut(&self.key) else {
            return;
        };
        if slot
            .opening
            .as_ref()
            .is_some_and(|opening| opening.id == self.id)
        {
            slot.opening = None;
            if slot.live.strong_count() == 0 {
                hub.folders.remove(&self.key);
            }
        }
    }
}

/// The hub a folder is registered in, and the slot it is registered under,
/// which its bridge consults when its bearer changes identity.
struct HubLink {
    hub: std::sync::Weak<std::sync::Mutex<HubState>>,
    folder: String,
    /// The identity of the folder's slot, which the bridge keeps whatever
    /// bearer its stream later resumes on.
    identity: BearerIdentity,
}

/// A folder's shared server stream, owned by the watches attached to it.
/// Dropping the last owner cancels the bridge, which closes the server stream,
/// and removes the folder's slot from the hub.
struct FolderWatch {
    subscribers: Arc<WatchSubscribers>,
    /// The bridge until the first subscription starts it, so the first frame
    /// has a subscriber.
    bridge: std::sync::Mutex<Option<futures::future::BoxFuture<'static, ()>>>,
    /// The runtime of the watch that opened the folder, which runs the bridge.
    runtime: tokio::runtime::Handle,
    hub: std::sync::Weak<std::sync::Mutex<HubState>>,
    key: SlotKey,
    _stop: tokio_util::sync::DropGuard,
}

impl FolderWatch {
    fn new(
        stream: FolderStream,
        hub: std::sync::Weak<std::sync::Mutex<HubState>>,
        key: SlotKey,
        runtime: tokio::runtime::Handle,
    ) -> Arc<Self> {
        let subscribers = Arc::new(WatchSubscribers::default());
        let stop = CancellationToken::new();
        let stopped = stop.clone();
        // Ends the folder however the bridge stops: a panic, or the runtime
        // that runs it shutting down, closes every subscriber's stream, so no
        // watch waits on a bridge that is gone and none attaches to it.
        let ender = EndOnStop {
            subscribers: Arc::clone(&subscribers),
            prefix: stream.prefix.clone(),
        };
        let link = HubLink {
            hub: hub.clone(),
            folder: key.0.clone(),
            identity: key.1,
        };
        let bridge = folder_bridge(stream, Arc::clone(&subscribers), link);
        let bridge = async move {
            let _ender = ender;
            tokio::select! {
                () = stopped.cancelled() => {}
                () = bridge => {}
            }
        }
        .boxed();
        Arc::new(Self {
            subscribers,
            bridge: std::sync::Mutex::new(Some(bridge)),
            runtime,
            hub,
            key,
            _stop: stop.drop_guard(),
        })
    }

    /// Attach a new watch, or `None` once the folder's watch has ended or the
    /// folder has retired, so the caller opens a fresh stream rather than
    /// joining one that delivers nothing more. The caller [`Self::start`]s the
    /// folder once it holds no lock.
    fn attach(self: &Arc<Self>) -> Option<WatchSubscription> {
        let owner = Arc::new(WatchOwner {
            folder: std::sync::Mutex::new(Arc::clone(self)),
        });
        let receiver = self.subscribers.attach(Arc::downgrade(&owner))?;
        Some(WatchSubscription { receiver, owner })
    }

    /// Attach a watch that shared this folder's open. A folder that ended
    /// before it attached hands it that end, as its own stream would have.
    /// `None` when the folder retired instead: it delivers nothing more, and
    /// its end, if any, is not this watch's.
    fn attach_opened(self: &Arc<Self>) -> Option<WatchSubscription> {
        if let Some(subscription) = self.attach() {
            return Some(subscription);
        }
        let error = {
            let state = self.subscribers.lock();
            if state.retired {
                return None;
            }
            state.ended.clone()?
        };
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        let _ = sender.send(Err(error));
        Some(WatchSubscription {
            receiver,
            owner: Arc::new(WatchOwner {
                folder: std::sync::Mutex::new(Arc::clone(self)),
            }),
        })
    }

    /// Start the bridge if no watch has yet. It runs on the runtime of the
    /// watch that opened the folder, whichever watch attaches first: a folder
    /// costs no thread of its own, however many watches it has.
    fn start(&self) {
        let bridge = self
            .bridge
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(bridge) = bridge {
            drop(self.runtime.spawn(bridge));
        }
    }
}

impl Drop for FolderWatch {
    fn drop(&mut self) {
        let Some(state) = self.hub.upgrade() else {
            return;
        };
        let mut hub = lock_hub(&state);
        // The slot may already hold a newer open of the same folder and identity.
        let gone = hub.folders.get(&self.key).is_some_and(|slot| {
            slot.opening.is_none() && std::ptr::eq(slot.live.as_ptr(), std::ptr::from_ref(self))
        });
        if gone {
            hub.folders.remove(&self.key);
        }
    }
}

/// Held by a folder's bridge task: when the task stops without ending the
/// watch, dropping this ends it.
struct EndOnStop {
    subscribers: Arc<WatchSubscribers>,
    prefix: Url,
}

impl Drop for EndOnStop {
    fn drop(&mut self) {
        if self.subscribers.is_finished() {
            return;
        }
        let error = if std::thread::panicking() {
            Error::new(
                ErrorCode::Internal,
                "omniverse-storage-service: the directory watch's task failed",
            )
        } else {
            Error::new(
                ErrorCode::Cancelled,
                "omniverse-storage-service: the runtime running the directory watch shut down",
            )
        };
        end_watch(&self.subscribers, &self.prefix, error);
    }
}

/// The folder a watch is attached to, which the watch owns. Moving the watch
/// to another folder moves its ownership with it.
struct WatchOwner {
    folder: std::sync::Mutex<Arc<FolderWatch>>,
}

fn lock_owner(owner: &WatchOwner) -> std::sync::MutexGuard<'_, Arc<FolderWatch>> {
    owner
        .folder
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// One live watch of a folder: its sender, and its owner, which names this
/// folder for as long as the sender is in this folder's list.
struct Subscriber {
    sender: tokio::sync::mpsc::UnboundedSender<Result<BackendChangeEvent>>,
    owner: std::sync::Weak<WatchOwner>,
}

/// The senders of a folder's live watches.
#[derive(Default)]
struct WatchSubscribers {
    state: std::sync::Mutex<SubscriberState>,
}

#[derive(Default)]
struct SubscriberState {
    senders: Vec<Subscriber>,
    /// The error the folder's watch ended with. A watch never joins it after
    /// this.
    ended: Option<Error>,
    /// The folder's watches moved to another folder's stream. A watch never
    /// joins it after this, and nothing is sent through it.
    retired: bool,
}

impl WatchSubscribers {
    fn lock(&self) -> std::sync::MutexGuard<'_, SubscriberState> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Whether the folder will deliver nothing more: it ended or retired.
    fn is_finished(&self) -> bool {
        let state = self.lock();
        state.ended.is_some() || state.retired
    }

    fn attach(
        &self,
        owner: std::sync::Weak<WatchOwner>,
    ) -> Option<tokio::sync::mpsc::UnboundedReceiver<Result<BackendChangeEvent>>> {
        let mut state = self.lock();
        if state.ended.is_some() || state.retired {
            return None;
        }
        // A dropped watch leaves its sender until something is sent; a quiet
        // folder sheds them here instead.
        state.senders.retain(|watch| !watch.sender.is_closed());
        let (sender, receiver) = tokio::sync::mpsc::unbounded_channel();
        state.senders.push(Subscriber { sender, owner });
        Some(receiver)
    }

    /// Deliver `item` to every live watch. `false` means the folder will
    /// deliver nothing more, and the bridge stops.
    fn send(&self, item: &Result<BackendChangeEvent>) -> bool {
        let mut state = self.lock();
        if state.ended.is_some() || state.retired {
            return false;
        }
        state
            .senders
            .retain(|watch| watch.sender.send(item.clone()).is_ok());
        true
    }

    /// Deliver `error` to every live watch as its last item and refuse later
    /// attaches. `announce` runs first, under the same lock, when any watch is
    /// still live to receive it, so no watch sees the end before it is
    /// announced. A watch dropped between that check and its delivery misses
    /// the end it was announced to.
    fn end(&self, error: Error, announce: impl FnOnce()) {
        let mut state = self.lock();
        if state.senders.iter().any(|watch| !watch.sender.is_closed()) {
            announce();
        }
        for watch in state.senders.drain(..) {
            if watch.sender.send(Err(error.clone())).is_err() {
                // A dropped watch whose sender was still listed.
                continue;
            }
            #[cfg(test)]
            watch_end_delivered();
        }
        state.ended.get_or_insert(error);
    }
}

#[cfg(test)]
thread_local! {
    /// Run on this thread each time a folder's end reaches one of its live
    /// watches: what a test observes at the moment that watch could see it.
    static WATCH_END_DELIVERED: std::cell::RefCell<Option<Box<dyn FnMut()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(test)]
fn watch_end_delivered() {
    WATCH_END_DELIVERED.with(|hook| {
        if let Some(hook) = hook.borrow_mut().as_mut() {
            hook();
        }
    });
}

/// One watch of a folder. As an iterator it blocks for the next event; as a
/// stream (`into_stream`) it is driven by the runtime with no thread of its
/// own. Dropping it detaches the watch; dropping the folder's last one closes
/// the folder's server stream.
pub struct WatchSubscription {
    receiver: tokio::sync::mpsc::UnboundedReceiver<Result<BackendChangeEvent>>,
    owner: Arc<WatchOwner>,
}

impl WatchSubscription {
    pub fn into_stream(self) -> impl Stream<Item = Result<BackendChangeEvent>> + Send + 'static {
        let Self { receiver, owner } = self;
        tokio_stream::wrappers::UnboundedReceiverStream::new(receiver).map(move |item| {
            let _owner = &owner;
            item
        })
    }
}

impl Iterator for WatchSubscription {
    type Item = Result<BackendChangeEvent>;

    fn next(&mut self) -> Option<Self::Item> {
        self.receiver.blocking_recv()
    }
}

fn convert_notification_event(
    prefix: &Url,
    event: notif::Event,
) -> Result<Option<BackendChangeEvent>> {
    let kind = match event.event_type.as_str() {
        "omni.storage.created" | "omni.storage.dir_created" => ChangeKind::Created,
        "omni.storage.deleted" | "omni.storage.dir_deleted" => ChangeKind::Deleted,
        _ => return Ok(None),
    };
    let resource_address = event_resource_address(&event).ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            "omniverse-storage-service watch event missing resource_address",
        )
    })?;
    // Normalize before the containment check below: the prefix is canonical, so
    // comparing a raw server address against it drops legitimate events as
    // out-of-prefix.
    //
    // One unaddressable path must not end the stream: the caller of this
    // function sends the error and returns, so propagating here would lose every
    // later event for every other path with it. Skip the event instead, which is
    // what the nucleus, azure, s3 and gcs watchers do for the same input.
    let address = match parse_server_address(&resource_address, "watch event resource_address") {
        Ok(address) => address,
        Err(error) => {
            tracing::warn!(
                target: "ovstorage::services_client",
                address = %redacted_address(&resource_address),
                reason = %error.message(),
                "omniverse-storage-service: watch event resource_address is not addressable; \
                 event skipped",
            );
            return Ok(None);
        }
    };
    ovstorage_plugin::address::relative_suffix(&address, prefix).ok_or_else(|| {
        Error::new(
            ErrorCode::Internal,
            // Both sides are rendered redacted: the address is server-supplied
            // and the prefix is the caller's watched root, so either may carry
            // userinfo or a signed query, and the two paths are what this
            // message is contrasting.
            format!(
                "omniverse-storage-service watch event address {} is outside watched prefix {}",
                RedactedUrl(&address),
                RedactedUrl(prefix)
            ),
        )
    })?;
    let at = event
        .occurred_at
        .as_ref()
        .and_then(crate::convert::timestamp_to_system_time)
        .unwrap_or_else(std::time::SystemTime::now);
    // the Notifications API `EventConsumerService` notification carries `event_type`,
    // `principal_identity`, `occurred_at`/`published_at`, and a generic
    // `message: google.protobuf.Struct` whose only consumed field today is
    // `resource_address`. The notification surface does not publish an
    // object etag, resource_identity, size, or object mtime alongside the
    // event, so those descriptive fields stay `None` until the Storage API wire
    // adds them.
    Ok(Some(BackendChangeEvent::Object {
        address,
        kind,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        at,
    }))
}

fn event_resource_address(event: &notif::Event) -> Option<String> {
    use ovstorage_services_protos::google::protobuf::value::Kind;
    let message = event.message.as_ref()?;
    let value = message.fields.get("resource_address")?;
    match value.kind.as_ref()? {
        Kind::StringValue(s) => Some(s.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod folder_probe_tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tonic::{Request, Response, Status};

    #[derive(Clone, Default)]
    struct FolderService {
        requests: Arc<Mutex<Vec<String>>>,
    }

    #[tonic::async_trait]
    impl ff::file_folder_service_server::FileFolderService for FolderService {
        type ListStream =
            Pin<Box<dyn Stream<Item = std::result::Result<ff::ListResponse, Status>> + Send>>;
        type ListStatStream =
            Pin<Box<dyn Stream<Item = std::result::Result<ff::ListStatResponse, Status>> + Send>>;

        async fn list_stat(
            &self,
            request: Request<ff::ListStatRequest>,
        ) -> std::result::Result<Response<Self::ListStatStream>, Status> {
            let uri = request.into_inner().folder.unwrap().uri;
            self.requests.lock().unwrap().push(uri.clone());
            let stream: Self::ListStatStream = match Url::parse(&uri).unwrap().path() {
                "/missing-open/" => return Err(Status::not_found("missing folder")),
                "/missing-frame/" => Box::pin(futures::stream::iter([Err(Status::not_found(
                    "missing folder",
                ))])),
                "/denied/" => return Err(Status::permission_denied("denied folder")),
                "/unsupported/" => return Err(Status::unimplemented("folders unavailable")),
                "/first-frame/" => Box::pin(
                    futures::stream::iter([Ok(ff::ListStatResponse::default())])
                        .chain(futures::stream::pending()),
                ),
                _ => Box::pin(futures::stream::empty()),
            };
            Ok(Response::new(stream))
        }

        async fn list(
            &self,
            _request: Request<ff::ListRequest>,
        ) -> std::result::Result<Response<Self::ListStream>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn create_folder(
            &self,
            _request: Request<ff::CreateFolderRequest>,
        ) -> std::result::Result<Response<ff::CreateFolderResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn delete_folder(
            &self,
            _request: Request<ff::DeleteFolderRequest>,
        ) -> std::result::Result<Response<ff::DeleteFolderResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }

        async fn get_folder_mode(
            &self,
            _request: Request<ff::GetFolderModeRequest>,
        ) -> std::result::Result<Response<ff::GetFolderModeResponse>, Status> {
            Err(Status::unimplemented("unused"))
        }
    }

    async fn backend(
        service: FolderService,
    ) -> (OmniverseStorageBackend, tokio::task::JoinHandle<()>) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(ff::file_folder_service_server::FileFolderServiceServer::new(service))
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server)))
                .await
                .unwrap();
        });
        (backend_on(client).await, server_task)
    }

    async fn backend_on(client: tokio::io::DuplexStream) -> OmniverseStorageBackend {
        let mut client_io = Some(client);
        let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_| {
                let io = client_io.take().expect("connector called once");
                async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(io)) }
            }))
            .await
            .unwrap();
        let transport = OmniverseStorageTransport::with_channels(
            channel.clone(),
            channel,
            crate::auth::DiscoveryState::new("folder-test"),
        );
        OmniverseStorageBackend::new("http://duplex".into(), Capabilities::empty(), transport)
    }

    #[tokio::test(start_paused = true)]
    async fn compound_stat_keeps_only_the_returned_errors_pushback() {
        use crate::overload::Pushback;
        use tonic::body::Body;
        use tonic::codegen::http;

        for (path, method, primary_hint, metadata_hint, expected) in [
            ("file", "Stat", None, -1_i64, None),
            (
                "folder/",
                "ListStat",
                Some(-1),
                0,
                Some(Pushback::DoNotRetry),
            ),
        ] {
            let (client, server) = tokio::io::duplex(64 * 1024);
            let replies = Arc::new(Mutex::new(Vec::new()));
            let rpc_replies = replies.clone();
            let service = tower::service_fn(move |request: http::Request<Body>| {
                let rpc_replies = rpc_replies.clone();
                async move {
                    let rpc = request.uri().path().rsplit('/').next().unwrap();
                    let hint = if rpc == "GetMetadata" {
                        tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                        Some(metadata_hint)
                    } else {
                        assert_eq!(rpc, method);
                        primary_hint
                    };
                    let mut status = Status::unavailable(rpc);
                    if let Some(ms) = hint {
                        status
                            .metadata_mut()
                            .insert("grpc-retry-pushback-ms", ms.into());
                    }
                    rpc_replies.lock().unwrap().push(rpc.to_owned());
                    Ok::<_, std::convert::Infallible>(status.into_http::<Body>())
                }
            });
            let server_task =
                tokio::spawn(tonic::transport::Server::builder().serve_with_incoming(
                    service,
                    tokio_stream::once(Ok::<_, std::io::Error>(server)),
                ));
            let backend = backend_on(client).await;
            let target = ResolvedTarget {
                backend_id: ovstorage_plugin::BackendId("folder-test".into()),
                resolved_address: Url::parse(&format!("omni://server/{path}")).unwrap(),
            };
            let opts = StatOptions {
                fields: InfoFields::USER_METADATA,
                ..Default::default()
            };
            let (result, hint) = with_pushback_scope(backend.stat(target, opts, None)).await;
            let error = result.unwrap_err();
            assert_eq!(error.code(), ErrorCode::Transient);
            assert!(error.message().ends_with(method), "{error}");
            assert_eq!(*replies.lock().unwrap(), [method, "GetMetadata"]);
            assert_eq!(hint, expected, "{path}");
            server_task.abort();
        }
    }

    #[tokio::test]
    async fn folder_stat_accepts_empty_or_first_frame_without_file_or_version_service() {
        let service = FolderService::default();
        let requests = service.requests.clone();
        let (backend, server) = backend(service).await;
        for path in ["empty/", "first-frame/", "empty?key=value"] {
            let address = Url::parse(&format!("omni://server/{path}")).unwrap();
            let target = ResolvedTarget {
                backend_id: ovstorage_plugin::BackendId("folder-test".into()),
                resolved_address: address.clone(),
            };
            let opts = StatOptions {
                fields: InfoFields::all(),
                versioned_address: true,
            };
            let info = tokio::time::timeout(std::time::Duration::from_secs(2), async {
                if ovstorage_plugin::address::is_directory(&address) {
                    backend.stat(target, opts, None).await
                } else {
                    backend.stat_folder(&target, &opts).await
                }
            })
            .await
            .expect("folder probe must not wait for a second frame")
            .unwrap();
            assert_eq!(info.kind, ObjectKind::Directory);
            assert_eq!(info.address, address);
            assert!(info.versioned_address.is_none());
            assert!(info.user_metadata.is_none());
        }
        assert_eq!(
            *requests.lock().unwrap(),
            [
                "omni://server/empty/",
                "omni://server/first-frame/",
                "omni://server/empty/?key=value",
            ]
        );
        server.abort();
    }

    #[tokio::test]
    async fn folder_probe_maps_open_and_first_message_errors() {
        let (backend, server) = backend(FolderService::default()).await;
        for (path, code) in [
            ("missing-open", ErrorCode::NotFound),
            ("missing-frame", ErrorCode::NotFound),
            ("denied", ErrorCode::PermissionDenied),
            ("unsupported", ErrorCode::Unsupported),
        ] {
            let folder = Url::parse(&format!("omni://server/{path}/")).unwrap();
            let error = probe_folder_with_transport(&backend.transport, &folder)
                .await
                .unwrap_err();
            assert_eq!(error.code(), code, "{path}");
        }
        server.abort();
    }
}

#[cfg(test)]
mod watch_tests {
    use std::pin::Pin;
    use std::sync::{Arc, Mutex, OnceLock};

    use super::*;
    use futures::Stream;
    use ovstorage_services_protos::google::protobuf::{Struct, Value, value::Kind};

    fn make_event(event_type: &str, resource_address: &str) -> notif::Event {
        let mut fields = std::collections::BTreeMap::new();
        fields.insert(
            "resource_address".to_string(),
            Value {
                kind: Some(Kind::StringValue(resource_address.into())),
            },
        );
        notif::Event {
            event_type: event_type.into(),
            principal_identity: String::new(),
            occurred_at: None,
            published_at: None,
            message: Some(Struct {
                fields: fields.into_iter().collect(),
            }),
        }
    }

    #[test]
    fn maps_created_event_and_strips_prefix() {
        let evt = convert_notification_event(
            &Url::parse("omni://server/folder/").unwrap(),
            make_event("omni.storage.created", "omni://server/folder/file.usd"),
        )
        .unwrap()
        .expect("event present");
        match evt {
            BackendChangeEvent::Object { address, kind, .. } => {
                assert_eq!(address.as_str(), "omni://server/folder/file.usd");
                assert!(matches!(kind, ChangeKind::Created));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn maps_dir_deleted_event() {
        let evt = convert_notification_event(
            &Url::parse("omni://server/folder/").unwrap(),
            make_event("omni.storage.dir_deleted", "omni://server/folder/sub"),
        )
        .unwrap()
        .expect("event present");
        match evt {
            BackendChangeEvent::Object { kind, .. } => {
                assert!(matches!(kind, ChangeKind::Deleted));
            }
            other => panic!("unexpected: {other:?}"),
        }
    }

    #[test]
    fn ignores_unknown_event_type() {
        let evt = convert_notification_event(
            &Url::parse("omni://server/folder/").unwrap(),
            make_event("omni.other.event", "omni://server/folder/x"),
        )
        .unwrap();
        assert!(evt.is_none());
    }

    #[test]
    fn errors_on_event_without_resource_address() {
        let event = notif::Event {
            event_type: "omni.storage.created".into(),
            principal_identity: String::new(),
            occurred_at: None,
            published_at: None,
            message: None,
        };
        let err =
            convert_notification_event(&Url::parse("omni://server/").unwrap(), event).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    #[test]
    fn errors_on_event_outside_watched_prefix() {
        let err = convert_notification_event(
            &Url::parse("omni://server/folder/").unwrap(),
            make_event("omni.storage.created", "omni://server/other/file.usd"),
        )
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    #[derive(Clone, Default)]
    struct ReconnectProbe {
        requests: Arc<Mutex<Vec<Option<String>>>>,
        bearers: Arc<Mutex<Vec<Option<String>>>>,
        /// One answer per subscription, in order; empty keeps the probe's
        /// token-then-event default.
        script: Arc<Vec<ProbeAnswer>>,
    }

    #[derive(Clone)]
    enum ProbeAnswer {
        Refuse(tonic::Status),
        /// Answer nothing for the duration, then refuse with the status.
        RefuseAfter(std::time::Duration, tonic::Status),
        Serve {
            frames: Vec<notif::ConsumeNonDurableEventsResponse>,
            end: ProbeEnd,
        },
    }

    #[derive(Clone)]
    enum ProbeEnd {
        Fail(tonic::Status),
        /// Send nothing more for `after`, then fail with the status.
        FailAfter(std::time::Duration, tonic::Status),
        Hold,
        /// Send nothing more until the stream is dropped, which sets the flag.
        HoldUntilDropped(Arc<std::sync::atomic::AtomicBool>),
        /// Keep sending one event for `address` until the stream is dropped,
        /// which sets `closed`.
        Trickle {
            address: &'static str,
            closed: Arc<std::sync::atomic::AtomicBool>,
        },
    }

    impl ReconnectProbe {
        fn scripted(script: Vec<ProbeAnswer>) -> Self {
            Self {
                script: Arc::new(script),
                ..Self::default()
            }
        }

        fn answer(&self, index: usize) -> std::result::Result<NotificationStream, tonic::Status> {
            use futures::StreamExt as _;

            struct SetOnDrop(Arc<std::sync::atomic::AtomicBool>);
            impl Drop for SetOnDrop {
                fn drop(&mut self) {
                    self.0.store(true, std::sync::atomic::Ordering::SeqCst);
                }
            }

            let (frames, end) = match self.script.get(index).cloned() {
                None => {
                    return Err(tonic::Status::permission_denied("probe script exhausted"));
                }
                Some(ProbeAnswer::Refuse(status) | ProbeAnswer::RefuseAfter(_, status)) => {
                    return Err(status);
                }
                Some(ProbeAnswer::Serve { frames, end }) => (frames, end),
            };
            let frames = futures::stream::iter(frames.into_iter().map(Ok));
            Ok(match end {
                ProbeEnd::Fail(status) => {
                    Box::pin(frames.chain(futures::stream::once(async move { Err(status) })))
                }
                ProbeEnd::FailAfter(after, status) => {
                    Box::pin(frames.chain(futures::stream::once(async move {
                        tokio::time::sleep(after).await;
                        Err(status)
                    })))
                }
                ProbeEnd::Hold => Box::pin(frames.chain(futures::stream::pending())),
                ProbeEnd::HoldUntilDropped(closed) => Box::pin(frames.chain(
                    futures::stream::unfold(SetOnDrop(closed), |guard| async move {
                        let _guard = guard;
                        futures::future::pending::<
                            Option<(
                                std::result::Result<
                                    notif::ConsumeNonDurableEventsResponse,
                                    tonic::Status,
                                >,
                                SetOnDrop,
                            )>,
                        >()
                        .await
                    }),
                )),
                ProbeEnd::Trickle { address, closed } => Box::pin(frames.chain(
                    futures::stream::unfold(SetOnDrop(closed), move |guard| async move {
                        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                        Some((Ok(event_frame(address)), guard))
                    }),
                )),
            })
        }
    }

    fn token_frame(token: &str) -> notif::ConsumeNonDurableEventsResponse {
        notif::ConsumeNonDurableEventsResponse {
            events: Vec::new(),
            reconnect_token: token.into(),
        }
    }

    fn event_frame(address: &str) -> notif::ConsumeNonDurableEventsResponse {
        notif::ConsumeNonDurableEventsResponse {
            events: vec![make_event("omni.storage.created", address)],
            reconnect_token: String::new(),
        }
    }

    type DurableNotificationStream = Pin<
        Box<
            dyn Stream<
                    Item = std::result::Result<notif::ConsumeDurableEventsResponse, tonic::Status>,
                > + Send,
        >,
    >;

    type NotificationStream = Pin<
        Box<
            dyn Stream<
                    Item = std::result::Result<
                        notif::ConsumeNonDurableEventsResponse,
                        tonic::Status,
                    >,
                > + Send,
        >,
    >;

    #[tonic::async_trait]
    impl notif::event_consumer_service_server::EventConsumerService for ReconnectProbe {
        type ConsumeDurableEventsStream = DurableNotificationStream;
        type ConsumeNonDurableEventsStream = NotificationStream;

        async fn consume_durable_events(
            &self,
            _request: tonic::Request<notif::ConsumeDurableEventsRequest>,
        ) -> std::result::Result<tonic::Response<Self::ConsumeDurableEventsStream>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("durable events are not used"))
        }

        async fn consume_non_durable_events(
            &self,
            request: tonic::Request<tonic::Streaming<notif::ConsumeNonDurableEventsRequest>>,
        ) -> std::result::Result<tonic::Response<Self::ConsumeNonDurableEventsStream>, tonic::Status>
        {
            let bearer = request
                .metadata()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                .map(str::to_owned);
            self.bearers.lock().unwrap().push(bearer);
            let mut requests = request.into_inner();
            let request = requests
                .message()
                .await?
                .ok_or_else(|| tonic::Status::invalid_argument("missing watch request"))?;
            let reconnect_token = request.reconnect_token.filter(|token| !token.is_empty());
            let index = {
                let mut seen = self.requests.lock().unwrap();
                seen.push(reconnect_token);
                seen.len() - 1
            };
            if !self.script.is_empty() {
                let delay = match self.script.get(index) {
                    Some(ProbeAnswer::RefuseAfter(after, _)) => Some(*after),
                    _ => None,
                };
                if let Some(delay) = delay {
                    tokio::time::sleep(delay).await;
                }
                return self.answer(index).map(tonic::Response::new);
            }
            let response = if index == 0 {
                notif::ConsumeNonDurableEventsResponse {
                    events: Vec::new(),
                    reconnect_token: "service-owned-token".into(),
                }
            } else {
                notif::ConsumeNonDurableEventsResponse {
                    events: vec![make_event(
                        "omni.storage.created",
                        "omni://server/folder/resumed.usd",
                    )],
                    reconnect_token: "next-service-owned-token".into(),
                }
            };

            Ok(tonic::Response::new(Box::pin(futures::stream::iter([Ok(
                response,
            )]))))
        }

        async fn create_durable_queue(
            &self,
            _request: tonic::Request<notif::CreateDurableQueueRequest>,
        ) -> std::result::Result<tonic::Response<notif::CreateDurableQueueResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("durable queues are not used"))
        }

        async fn delete_durable_queue(
            &self,
            _request: tonic::Request<notif::DeleteDurableQueueRequest>,
        ) -> std::result::Result<tonic::Response<notif::DeleteDurableQueueResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("durable queues are not used"))
        }

        async fn update_durable_queue(
            &self,
            _request: tonic::Request<notif::UpdateDurableQueueRequest>,
        ) -> std::result::Result<tonic::Response<notif::UpdateDurableQueueResponse>, tonic::Status>
        {
            Err(tonic::Status::unimplemented("durable queues are not used"))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn clean_reconnect_uses_the_backend_owned_token() {
        let probe = ReconnectProbe::default();
        let requests = probe.requests.clone();
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    notif::event_consumer_service_server::EventConsumerServiceServer::new(probe),
                )
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server)))
                .await
                .ok();
        });
        let mut client_io = Some(client);
        let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_| {
                let io = client_io.take().expect("connector called once");
                async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(io)) }
            }))
            .await
            .expect("duplex connect");
        let transport = crate::transport::OmniverseStorageTransport::with_channels(
            channel.clone(),
            channel,
            crate::auth::DiscoveryState::new("watch-test"),
        );
        let mut capabilities = Capabilities::empty();
        capabilities.supports_watch_directory = true;
        let backend = OmniverseStorageBackend::new("http://duplex".into(), capabilities, transport);
        let stream = backend
            .watch_directory(
                ResolvedTarget {
                    backend_id: ovstorage_plugin::BackendId("watch-test".into()),
                    resolved_address: Url::parse("omni://server/folder/").unwrap(),
                },
                WatchDirectoryOptions::default(),
                None,
            )
            .await
            .expect("watch should open");

        let event = tokio::task::spawn_blocking(move || stream.into_iter().next())
            .await
            .expect("watch pull task");
        assert!(matches!(event, Some(Ok(BackendChangeEvent::Object { .. }))));
        let seen = requests.lock().unwrap().clone();
        assert!(
            seen.len() >= 2,
            "bridge should reopen after the clean close"
        );
        assert_eq!(
            seen[0], None,
            "a new caller subscription must not supply a reconnect token"
        );
        assert_eq!(
            seen[1].as_deref(),
            Some("service-owned-token"),
            "the bridge must keep the service reconnect token private and use it after a clean close"
        );
        server_task.abort();
    }

    /// The service's text for its own consumer cancel, as observed on RC.
    const RC_BROKER_CANCEL: &str =
        "The broker cancelled this stream's consumer. Reconnect to resume consuming.";
    const TEST_BEARER: &str = "watch-bridge-test-bearer";
    const PREFIX_SECRET: &str = "watch-prefix-secret";

    fn broker_cancel() -> tonic::Status {
        tonic::Status::internal(RC_BROKER_CANCEL)
    }

    /// Every event the process emits from the first call on. The bridge logs
    /// from its own thread, so only a process-wide capture sees it;
    /// concurrently running tests share it and filter by their prefix.
    fn captured_events() -> &'static ovstorage_test_log::ProcessLogs {
        static EVENTS: OnceLock<ovstorage_test_log::ProcessLogs> = OnceLock::new();
        EVENTS.get_or_init(ovstorage_test_log::ProcessLogs::start)
    }

    fn watch_end_warnings(prefix: &str) -> Vec<String> {
        let redacted = RedactedUrl(&Url::parse(prefix).unwrap()).to_string();
        captured_events()
            .lines()
            .iter()
            .filter(|line| {
                line.starts_with("WARN ovstorage::services_client ")
                    && line.contains(&format!("prefix={redacted}"))
            })
            .cloned()
            .collect()
    }

    /// Open a watch on `prefix` against `probe` over an in-memory channel that
    /// carries `TEST_BEARER`.
    async fn watch_with_probe(
        probe: ReconnectProbe,
        prefix: &str,
    ) -> (WatchSubscription, tokio::task::JoinHandle<()>) {
        let (stream, server_task, _) = watch_with_probe_on_transport(probe, prefix).await;
        (stream, server_task)
    }

    /// [`watch_with_probe`], also returning the transport the watch runs on.
    async fn watch_with_probe_on_transport(
        probe: ReconnectProbe,
        prefix: &str,
    ) -> (
        WatchSubscription,
        tokio::task::JoinHandle<()>,
        crate::transport::OmniverseStorageTransport,
    ) {
        let (backend, server_task, transport) = probe_backend(probe).await;
        let stream = open_probe_watch(&backend, prefix).await;
        (stream, server_task, transport)
    }

    /// A backend whose event-consumer service is `probe`, with the transport it
    /// runs on.
    async fn probe_backend(
        probe: ReconnectProbe,
    ) -> (
        OmniverseStorageBackend,
        tokio::task::JoinHandle<()>,
        crate::transport::OmniverseStorageTransport,
    ) {
        let (client, server) = tokio::io::duplex(64 * 1024);
        let server_task = tokio::spawn(async move {
            tonic::transport::Server::builder()
                .add_service(
                    notif::event_consumer_service_server::EventConsumerServiceServer::new(probe),
                )
                .serve_with_incoming(tokio_stream::once(Ok::<_, std::io::Error>(server)))
                .await
                .ok();
        });
        let mut client_io = Some(client);
        let channel = tonic::transport::Endpoint::try_from("http://[::]:50051")
            .unwrap()
            .connect_with_connector(tower::service_fn(move |_| {
                let io = client_io.take().expect("connector called once");
                async move { Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(io)) }
            }))
            .await
            .expect("duplex connect");
        let state = crate::auth::DiscoveryState::new("watch-test");
        state.install_tokens(TEST_BEARER.into(), None, None).await;
        let transport = crate::transport::OmniverseStorageTransport::with_channels(
            channel.clone(),
            channel,
            state,
        );
        let mut capabilities = Capabilities::empty();
        capabilities.supports_watch_directory = true;
        let backend =
            OmniverseStorageBackend::new("http://duplex".into(), capabilities, transport.clone());
        (backend, server_task, transport)
    }

    async fn open_probe_watch(
        backend: &OmniverseStorageBackend,
        prefix: &str,
    ) -> WatchSubscription {
        try_open_probe_watch(backend, prefix)
            .await
            .expect("watch should open")
    }

    async fn try_open_probe_watch(
        backend: &OmniverseStorageBackend,
        prefix: &str,
    ) -> Result<WatchSubscription> {
        backend
            .watch_directory(
                ResolvedTarget {
                    backend_id: ovstorage_plugin::BackendId("watch-test".into()),
                    resolved_address: Url::parse(prefix).unwrap(),
                },
                WatchDirectoryOptions::default(),
                None,
            )
            .await
    }

    /// The first `count` items, read on a blocking worker.
    async fn take_items(
        mut stream: WatchSubscription,
        count: usize,
    ) -> (WatchSubscription, Vec<Result<BackendChangeEvent>>) {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::task::spawn_blocking(move || {
                let items = stream.by_ref().take(count).collect();
                (stream, items)
            }),
        )
        .await
        .expect("watch delivers within ten seconds")
        .expect("watch reader completes")
    }

    /// Every item up to the end of the stream. The stream ends only once the
    /// bridge has returned, so any log line it emits is already captured.
    async fn drain(stream: WatchSubscription) -> Vec<Result<BackendChangeEvent>> {
        tokio::time::timeout(
            std::time::Duration::from_secs(20),
            tokio::task::spawn_blocking(move || stream.collect()),
        )
        .await
        .expect("watch ends within twenty seconds")
        .expect("watch reader completes")
    }

    fn assert_created(item: &Result<BackendChangeEvent>, expected: &str) {
        match item {
            Ok(BackendChangeEvent::Object { address, kind, .. }) => {
                assert_eq!(address.as_str(), expected);
                assert!(matches!(kind, ChangeKind::Created));
            }
            other => panic!("expected a created object, got {other:?}"),
        }
    }

    fn assert_ends_with(items: &[Result<BackendChangeEvent>], code: ErrorCode) {
        let (last, earlier) = items.split_last().expect("the watch yields its end");
        match last {
            Err(error) => assert_eq!(error.code(), code, "unexpected end: {error:?}"),
            Ok(event) => panic!("expected the watch to end with {code:?}, got {event:?}"),
        }
        assert!(
            earlier.iter().all(Result::is_ok),
            "an Err must be the stream's last item: {items:?}"
        );
    }

    #[test]
    fn broker_cancel_matcher_is_narrow() {
        let mapped = map_status(broker_cancel());
        assert!(
            mapped
                .message()
                .starts_with("omniverse-storage-service: The broker cancelled")
        );
        assert!(watch_loss_is_broker_cancel(&mapped));
        assert!(watch_loss_is_broker_cancel(&map_status(
            tonic::Status::internal(format!("consumer stream ended: {RC_BROKER_CANCEL}"))
        )));
        for other in ["something else", "", "Reconnect to resume consuming."] {
            assert!(
                !watch_loss_is_broker_cancel(&map_status(tonic::Status::internal(other))),
                "{other:?} must not match"
            );
        }
        for &code in ErrorCode::KNOWN {
            if code == ErrorCode::Internal {
                continue;
            }
            let error = Error::new(
                code,
                format!("omniverse-storage-service: {RC_BROKER_CANCEL}"),
            );
            assert!(
                !watch_loss_is_broker_cancel(&error),
                "the phrase under {code:?} must not match"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broker_cancel_resubscribes_with_reconnect_token() {
        let prefix = "omni://server/broker-cancel/";
        let resumed = "omni://server/broker-cancel/resumed.usd";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("cancel-token")],
                end: ProbeEnd::Fail(broker_cancel()),
            },
            ProbeAnswer::Serve {
                frames: vec![event_frame(resumed)],
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let (stream, server_task) = watch_with_probe(probe, prefix).await;

        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], resumed);
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, Some("cancel-token".to_owned())],
            "the cancel must be resubscribed with the token the stream issued"
        );
        drop(stream);
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watch_moves_on_any_bearer_install() {
        let events = captured_events();
        let prefix = "omni://server/any-install/";
        let first = "omni://server/any-install/first.usd";
        let resumed = "omni://server/any-install/resumed.usd";
        let refreshed = "watch-bridge-refreshed-bearer";
        let first_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("install-token"), event_frame(first)],
                end: ProbeEnd::HoldUntilDropped(first_closed.clone()),
            },
            ProbeAnswer::Serve {
                frames: vec![event_frame(resumed)],
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (stream, server_task, transport) = watch_with_probe_on_transport(probe, prefix).await;

        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], first);
        // A bearer the plugin installs itself, as a background refresh does.
        transport
            .auth_state()
            .install_tokens(refreshed.into(), None, None)
            .await;
        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], resumed);
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, Some("install-token".to_owned())],
            "the replacement resumes after the token the first stream issued"
        );
        assert_eq!(
            *bearers.lock().unwrap(),
            vec![
                Some(format!("Bearer {TEST_BEARER}")),
                Some(format!("Bearer {refreshed}")),
            ]
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !first_closed.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first stream is dropped once the replacement is open");
        drop(stream);
        server_task.abort();
        for line in events.lines() {
            assert!(
                !line.contains(TEST_BEARER) && !line.contains(refreshed),
                "bearer leaked: {line}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn identity_change_moves_without_the_old_reconnect_token() {
        let events = captured_events();
        let prefix = "omni://server/identity-change/";
        let first = "omni://server/identity-change/first.usd";
        let fresh = "omni://server/identity-change/fresh.usd";
        let other = "watch-bridge-other-principal-bearer";
        let first_closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("first-principal-token"), event_frame(first)],
                end: ProbeEnd::HoldUntilDropped(first_closed.clone()),
            },
            ProbeAnswer::Serve {
                frames: vec![event_frame(fresh)],
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (stream, server_task, transport) = watch_with_probe_on_transport(probe, prefix).await;

        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], first);
        // An interactive sign-in installs another principal's bearer.
        transport
            .auth_state()
            .replace_tokens(other.into(), None, None)
            .await;
        let (stream, items) = take_items(stream, 2).await;
        assert!(
            matches!(items[0], Ok(BackendChangeEvent::Lapsed { since: None })),
            "a fresh subscription for the new principal is a gap, got {:?}",
            items[0]
        );
        assert_created(&items[1], fresh);
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, None],
            "the first principal's token must not ride the second principal's bearer"
        );
        assert_eq!(
            *bearers.lock().unwrap(),
            vec![
                Some(format!("Bearer {TEST_BEARER}")),
                Some(format!("Bearer {other}")),
            ]
        );
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !first_closed.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the first principal's stream is dropped once the replacement is open");
        drop(stream);
        server_task.abort();
        for line in events.lines() {
            assert!(
                !line.contains(TEST_BEARER) && !line.contains(other),
                "bearer leaked: {line}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_open_sends_the_bearer_it_checked_not_the_live_one() {
        let prefix = "omni://server/pinned-bearer/";
        let captured = "watch-bridge-captured-bearer";
        let live = "watch-bridge-live-other-principal-bearer";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (stream, server_task, transport) = watch_with_probe_on_transport(probe, prefix).await;
        // Another principal's bearer lands after the caller captured its own:
        // the open must still carry the captured one with the checked token.
        transport
            .auth_state()
            .replace_tokens(live.into(), None, None)
            .await;
        let opened = open_watch_stream(
            &transport,
            build_watch_filter_groups(prefix),
            Some("checked-token".into()),
            Some(captured),
        )
        .await
        .expect("the pinned open succeeds");
        assert_eq!(
            bearers.lock().unwrap()[1],
            Some(format!("Bearer {captured}"))
        );
        assert_eq!(
            requests.lock().unwrap()[1].as_deref(),
            Some("checked-token")
        );
        drop(opened);
        drop(stream);
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn broker_cancel_with_refused_token_lapses_and_continues() {
        let prefix = "omni://server/broker-cancel-refused/";
        let fresh = "omni://server/broker-cancel-refused/fresh.usd";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("refused-token")],
                end: ProbeEnd::Fail(broker_cancel()),
            },
            ProbeAnswer::Refuse(tonic::Status::invalid_argument("reconnect token expired")),
            ProbeAnswer::Serve {
                frames: vec![event_frame(fresh)],
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let (stream, server_task) = watch_with_probe(probe, prefix).await;

        let (stream, items) = take_items(stream, 2).await;
        assert!(
            matches!(items[0], Ok(BackendChangeEvent::Lapsed { since: None })),
            "a refused token must yield one Lapsed first, got {:?}",
            items[0]
        );
        assert_created(&items[1], fresh);
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, Some("refused-token".to_owned()), None]
        );
        drop(stream);
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn repeated_broker_cancels_end_after_reconnect_attempts() {
        let prefix = "omni://server/broker-cancel-repeated/";
        let mut script = vec![ProbeAnswer::Serve {
            frames: vec![token_frame("repeated-token")],
            end: ProbeEnd::Fail(broker_cancel()),
        }];
        for _ in 0..WATCH_RECONNECT_ATTEMPTS {
            script.push(ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Fail(broker_cancel()),
            });
        }
        let probe = ReconnectProbe::scripted(script);
        let requests = probe.requests.clone();
        let (stream, server_task) = watch_with_probe(probe, prefix).await;

        let items = drain(stream).await;
        assert_ends_with(&items, ErrorCode::Internal);
        assert_eq!(
            requests.lock().unwrap().len(),
            WATCH_RECONNECT_ATTEMPTS as usize + 1
        );
        server_task.abort();
    }

    /// The next item of a pushed watch stream, bounded so a missing event
    /// fails the test rather than hanging it.
    async fn next_pushed(
        stream: &mut (impl Stream<Item = Result<BackendChangeEvent>> + Unpin),
    ) -> Option<Result<BackendChangeEvent>> {
        tokio::time::timeout(std::time::Duration::from_secs(10), stream.next())
            .await
            .expect("watch delivers within ten seconds")
    }

    fn trickle(address: &'static str) -> (ProbeAnswer, Arc<std::sync::atomic::AtomicBool>) {
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let answer = ProbeAnswer::Serve {
            frames: Vec::new(),
            end: ProbeEnd::Trickle {
                address,
                closed: closed.clone(),
            },
        };
        (answer, closed)
    }

    async fn until_closed(closed: &std::sync::atomic::AtomicBool) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !closed.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the server stream closes within ten seconds");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watches_of_one_folder_share_one_server_stream() {
        let prefix = "omni://server/shared/";
        let (answer, closed) = trickle("omni://server/shared/a.usd");
        let probe = ReconnectProbe::scripted(vec![answer]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let mut watches = Vec::new();
        for _ in 0..3 {
            watches.push(
                open_probe_watch(&backend, prefix)
                    .await
                    .into_stream()
                    .boxed(),
            );
        }
        assert_eq!(requests.lock().unwrap().len(), 1, "one server stream");
        for watch in &mut watches {
            assert_created(
                &next_pushed(watch)
                    .await
                    .expect("each watch hears the folder"),
                "omni://server/shared/a.usd",
            );
        }

        // The stream stays open while any watch does, and closes with the last.
        let last = watches.pop().unwrap();
        drop(watches);
        let mut last = last;
        // Past what was queued before the others dropped: the next event left
        // the server after they did.
        while let Some(Some(_)) = last.next().now_or_never() {}
        assert_created(
            &next_pushed(&mut last)
                .await
                .expect("the remaining watch still hears the folder"),
            "omni://server/shared/a.usd",
        );
        drop(last);
        until_closed(&closed).await;
        assert_eq!(requests.lock().unwrap().len(), 1);
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_first_watches_of_one_folder_open_one_stream() {
        let prefix = "omni://server/concurrent/";
        let (answer, _closed) = trickle("omni://server/concurrent/a.usd");
        let probe = ReconnectProbe::scripted(vec![answer]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let watches =
            futures::future::join_all((0..4).map(|_| open_probe_watch(&backend, prefix))).await;
        assert_eq!(requests.lock().unwrap().len(), 1, "one server stream");
        for watch in watches {
            let mut watch = watch.into_stream().boxed();
            assert!(matches!(next_pushed(&mut watch).await, Some(Ok(_))));
        }
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn watches_of_different_folders_open_their_own_streams() {
        let (first, _a) = trickle("omni://server/a/x.usd");
        let (second, _b) = trickle("omni://server/b/x.usd");
        let probe = ReconnectProbe::scripted(vec![first, second]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let a = open_probe_watch(&backend, "omni://server/a/").await;
        let b = open_probe_watch(&backend, "omni://server/b/").await;
        let again = open_probe_watch(&backend, "omni://server/a/").await;
        assert_eq!(requests.lock().unwrap().len(), 2, "one stream per folder");
        drop((a, b, again));
        server_task.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_after_its_folder_watch_ended_opens_a_fresh_stream() {
        let prefix = "omni://server/ended/";
        let (answer, _closed) = trickle("omni://server/ended/a.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Fail(tonic::Status::permission_denied("gone")),
            },
            answer,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let ended = drain(open_probe_watch(&backend, prefix).await).await;
        assert_ends_with(&ended, ErrorCode::PermissionDenied);
        let mut fresh = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        assert_created(
            &next_pushed(&mut fresh)
                .await
                .expect("the fresh watch delivers"),
            "omni://server/ended/a.usd",
        );
        assert_eq!(requests.lock().unwrap().len(), 2);
        server_task.abort();
    }

    /// On a paused clock, so the second watch attaches before the first
    /// stream's cancel whatever the machine's load.
    #[tokio::test(start_paused = true)]
    async fn a_refused_token_lapses_each_subscriber_once_from_one_reopen() {
        let prefix = "omni://server/refused-shared/";
        let (fresh, _closed) = trickle("omni://server/refused-shared/a.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("shared-token")],
                end: ProbeEnd::FailAfter(std::time::Duration::from_millis(300), broker_cancel()),
            },
            ProbeAnswer::Refuse(tonic::Status::invalid_argument("stale reconnect token")),
            fresh,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let mut first = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        let mut second = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        for watch in [&mut first, &mut second] {
            assert!(
                matches!(
                    next_pushed(watch).await,
                    Some(Ok(BackendChangeEvent::Lapsed { .. }))
                ),
                "each subscriber hears the gap"
            );
            assert_created(
                &next_pushed(watch).await.expect("and then the fresh stream"),
                "omni://server/refused-shared/a.usd",
            );
        }
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, Some("shared-token".to_owned()), None],
            "one re-open for the folder, not one per subscriber"
        );
        server_task.abort();
    }

    /// The service cancels a quiet folder's stream every few tens of seconds
    /// and sends it no frame. Each resumed stream outlives the reconnect
    /// budget, so the cancels never add up to the end of the watch.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_folder_outlives_repeated_broker_cancels() {
        let prefix = "omni://server/quiet/";
        let quiet = WATCH_RECONNECT_BUDGET + std::time::Duration::from_secs(1);
        let mut script = vec![ProbeAnswer::Serve {
            frames: vec![token_frame("quiet-token")],
            end: ProbeEnd::FailAfter(quiet, broker_cancel()),
        }];
        for _ in 0..WATCH_RECONNECT_ATTEMPTS * 2 {
            script.push(ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::FailAfter(quiet, broker_cancel()),
            });
        }
        let (live, _closed) = trickle("omni://server/quiet/a.usd");
        script.push(live);
        let probe = ReconnectProbe::scripted(script);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let mut watch = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        let item = tokio::time::timeout(std::time::Duration::from_secs(3600), watch.next())
            .await
            .expect("the watch delivers");
        assert_created(
            &item.expect("the watch is still open"),
            "omni://server/quiet/a.usd",
        );
        let seen = requests.lock().unwrap().clone();
        assert_eq!(seen.len(), WATCH_RECONNECT_ATTEMPTS as usize * 2 + 2);
        assert!(
            seen[1..]
                .iter()
                .all(|token| token.as_deref() == Some("quiet-token")),
            "every reconnect resumes: {seen:?}"
        );
        server_task.abort();
    }

    /// A folder's stream was authorized for the principal that opened it. A
    /// watch under another principal opens its own stream, so the service
    /// decides for that principal, even while the first stream stays live on
    /// the earlier bearer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_under_another_principal_is_authorized_by_its_own_open() {
        let prefix = "omni://server/principal/";
        let other = "watch-bridge-other-principal-bearer";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Refuse(tonic::Status::permission_denied(
                "not this principal's folder",
            )),
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let first = open_probe_watch(&backend, prefix).await;
        // An interactive sign-in installs another principal's bearer.
        transport
            .auth_state()
            .replace_tokens(other.into(), None, None)
            .await;
        let error = try_open_probe_watch(&backend, prefix)
            .await
            .err()
            .expect("the service refuses the second principal");
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error:?}");
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(
            *bearers.lock().unwrap(),
            vec![
                Some(format!("Bearer {TEST_BEARER}")),
                Some(format!("Bearer {other}")),
            ]
        );
        drop(first);
        server_task.abort();
    }

    /// Install `bearer` the way a credential bundle the host supplies is
    /// installed: merged into the current identity, with no grant run.
    fn install_supplied_bearer(
        transport: &crate::transport::OmniverseStorageTransport,
        bearer: &str,
    ) {
        let state = transport.auth_state();
        state
            .install_tokens_with_guarded_commit_if_identity_unchanged(
                bearer.into(),
                None,
                None,
                None,
                state.identity_generation(),
                None,
                false,
                crate::auth::BearerSource::Supplied,
                || {},
                |publish| publish(),
            )
            .unwrap()
            .expect("the merge commits");
    }

    /// A bearer the host supplies names whoever it was issued to, so a watch
    /// under it opens its own stream, and the service decides, even though no
    /// principal-replacing write came between the two bearers.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_under_a_supplied_bearer_is_authorized_by_its_own_open() {
        let prefix = "omni://server/supplied/";
        let other = "watch-bridge-supplied-bearer";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Refuse(tonic::Status::permission_denied("not this bearer's folder")),
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let first = open_probe_watch(&backend, prefix).await;
        let principal = transport.auth_state().bearer_with_principal().1;
        install_supplied_bearer(&transport, other);
        assert_eq!(
            transport.auth_state().bearer_with_principal().1,
            principal,
            "a merged bundle leaves the principal epoch where it was"
        );
        let error = try_open_probe_watch(&backend, prefix)
            .await
            .err()
            .expect("the service refuses the supplied bearer");
        assert_eq!(error.code(), ErrorCode::PermissionDenied, "{error:?}");
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(
            *bearers.lock().unwrap(),
            vec![
                Some(format!("Bearer {TEST_BEARER}")),
                Some(format!("Bearer {other}")),
            ]
        );
        drop(first);
        server_task.abort();
    }

    /// A bridge that resumes its subscription on a supplied bearer keeps that
    /// stream for the watches it already has. The service did not open it for
    /// the new bearer, so a new watch under that bearer opens its own stream,
    /// which the service authorizes.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stream_resumed_onto_a_supplied_bearer_is_not_shared() {
        let prefix = "omni://server/moved/";
        let first = "omni://server/moved/first.usd";
        let resumed = "omni://server/moved/resumed.usd";
        let other = "watch-bridge-moved-bearer";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("move-token"), event_frame(first)],
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Serve {
                frames: vec![event_frame(resumed)],
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let stream = open_probe_watch(&backend, prefix).await;
        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], first);
        install_supplied_bearer(&transport, other);
        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], resumed);

        let own = open_probe_watch(&backend, prefix).await;
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, Some("move-token".to_string()), None],
            "the new watch opens a fresh stream of its own"
        );
        assert_eq!(
            bearers.lock().unwrap().last().cloned().flatten(),
            Some(format!("Bearer {other}"))
        );
        drop((stream, own));
        server_task.abort();
    }

    /// A folder whose bearer changed identity and that has no subscription to
    /// resume joins the folder's stream for the new identity rather than
    /// opening a second one, and its watches hear a `Lapsed` first.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_folder_that_cannot_resume_joins_the_new_identitys_stream() {
        let prefix = "omni://server/join/";
        let shared = "omni://server/join/shared.usd";
        let (answer, _closed) = trickle(shared);
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::FailAfter(
                    std::time::Duration::from_millis(300),
                    tonic::Status::unavailable("the quiet stream drops"),
                ),
            },
            answer,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        // A quiet watch holds no reconnect token, so it stays on its bearer.
        let quiet = open_probe_watch(&backend, prefix).await;
        install_supplied_bearer(&transport, "watch-bridge-joined-bearer");
        let newer = open_probe_watch(&backend, prefix).await;
        let (newer, items) = take_items(newer, 1).await;
        assert_created(&items[0], shared);

        let (quiet, items) = take_items(quiet, 2).await;
        assert!(
            matches!(items[0], Ok(BackendChangeEvent::Lapsed { since: None })),
            "joining another stream is a gap, got {:?}",
            items[0]
        );
        assert_created(&items[1], shared);
        assert_eq!(
            requests.lock().unwrap().len(),
            2,
            "the quiet folder joined the newer stream instead of opening its own"
        );
        drop((quiet, newer));
        server_task.abort();
    }

    /// An open whose every waiter leaves is cancelled, even while the service
    /// withholds its answer, so a later watch sends a fresh request rather than
    /// joining a stalled one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_open_every_waiter_abandoned_is_cancelled_and_not_reused() {
        let prefix = "omni://server/abandoned/";
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::RefuseAfter(
                std::time::Duration::from_secs(60),
                tonic::Status::unavailable("never answers in time"),
            ),
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let cancel = CancellationToken::new();
        let cancelled = {
            let cancel = cancel.clone();
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                cancel.cancel();
            })
        };
        let error = backend
            .watch_directory(
                ResolvedTarget {
                    backend_id: ovstorage_plugin::BackendId("watch-test".into()),
                    resolved_address: Url::parse(prefix).unwrap(),
                },
                WatchDirectoryOptions::default(),
                Some(cancel),
            )
            .await
            .err()
            .expect("the caller cancelled");
        assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
        cancelled.await.unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !lock_hub(&backend.watch_hub.state).folders.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the abandoned open is cancelled and clears its slot");

        let fresh = try_open_probe_watch(&backend, prefix).await;
        assert!(fresh.is_ok(), "{:?}", fresh.err());
        assert_eq!(
            requests.lock().unwrap().len(),
            2,
            "a fresh open, not a resumed one"
        );
        drop(fresh);
        server_task.abort();
    }

    struct SetOnDrop(Arc<std::sync::atomic::AtomicBool>);

    impl Drop for SetOnDrop {
        fn drop(&mut self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// An open factory that makes `open` once.
    fn open_once<F>(open: F) -> impl FnMut() -> F {
        let mut open = Some(open);
        move || open.take().expect("the hub makes this open once")
    }

    /// An open that never finishes. It sets `armed` once it has started, so a
    /// test can wait until dropping it will set `dropped`.
    async fn stalled_open(
        dropped: Arc<std::sync::atomic::AtomicBool>,
        armed: Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<FolderStream> {
        let _dropped = SetOnDrop(dropped);
        armed.store(true, std::sync::atomic::Ordering::SeqCst);
        futures::future::pending::<Result<FolderStream>>().await
    }

    async fn until_set(flag: &std::sync::atomic::AtomicBool) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !flag.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("set within five seconds");
    }

    async fn until_opening(state: &std::sync::Mutex<HubState>) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while lock_hub(state)
                .folders
                .values()
                .all(|slot| slot.opening.is_none())
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("an open starts within five seconds");
    }

    /// Until the folder's open in flight has `count` waiters.
    async fn until_waiters(state: &std::sync::Mutex<HubState>, count: usize) {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !lock_hub(state).folders.values().any(|slot| {
                slot.opening
                    .as_ref()
                    .is_some_and(|opening| opening.waiters == count)
            }) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the waiters join within five seconds");
    }

    /// Dropping the hub cancels an open in flight: its request is dropped and
    /// its waiter is told the watch was cancelled.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_the_hub_cancels_an_open_in_flight() {
        let hub = WatchHub::default();
        let state = Arc::clone(&hub.state);
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let waiter = tokio::spawn({
            let state = Arc::clone(&state);
            let open = open_once(stalled_open(dropped.clone(), armed.clone()));
            async move {
                hub_watch(
                    &state,
                    "omni://server/hub/".into(),
                    BearerIdentity::default(),
                    open,
                )
                .await
                .map(drop)
            }
        });
        until_set(&armed).await;
        drop(hub);
        let error = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the waiter is released")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
        until_set(&dropped).await;
        assert!(lock_hub(&state).folders.is_empty());
    }

    /// The last waiter to leave an unfinished open cancels it and frees the
    /// slot; one waiter leaving while another remains does not.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_last_waiter_to_leave_cancels_the_open() {
        let hub = WatchHub::default();
        let state = Arc::clone(&hub.state);
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let spawn_waiter = |open| {
            let state = Arc::clone(&state);
            tokio::spawn(async move {
                hub_watch(
                    &state,
                    "omni://server/hub/".into(),
                    BearerIdentity::default(),
                    open,
                )
                .await
                .map(drop)
            })
        };
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let first = spawn_waiter(open_once(stalled_open(dropped.clone(), armed.clone())));
        until_opening(&state).await;
        let second = spawn_waiter(open_once(stalled_open(Arc::default(), Arc::default())));
        until_waiters(&state, 2).await;
        until_set(&armed).await;
        first.abort();
        let _ = first.await;
        until_waiters(&state, 1).await;
        assert!(
            !dropped.load(std::sync::atomic::Ordering::SeqCst),
            "a waiter remains, so the open goes on"
        );
        second.abort();
        let _ = second.await;
        until_set(&dropped).await;
        assert!(lock_hub(&state).folders.is_empty());
    }

    /// An open whose runtime shuts down frees its slot, and a watch waiting on
    /// it from another runtime is told the watch was cancelled rather than
    /// inheriting a folder no runtime drives.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_open_whose_runtime_shuts_down_frees_its_slot() {
        let hub = WatchHub::default();
        let state = Arc::clone(&hub.state);
        let opener = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let armed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        opener.spawn({
            let state = Arc::clone(&state);
            let open = open_once(stalled_open(dropped.clone(), armed.clone()));
            async move {
                let _ = hub_watch(
                    &state,
                    "omni://server/hub/".into(),
                    BearerIdentity::default(),
                    open,
                )
                .await;
            }
        });
        until_opening(&state).await;
        let waiter = tokio::spawn({
            let state = Arc::clone(&state);
            let open = open_once(stalled_open(Arc::default(), Arc::default()));
            async move {
                hub_watch(
                    &state,
                    "omni://server/hub/".into(),
                    BearerIdentity::default(),
                    open,
                )
                .await
                .map(drop)
            }
        });
        until_waiters(&state, 2).await;
        until_set(&armed).await;
        opener.shutdown_background();
        let error = tokio::time::timeout(std::time::Duration::from_secs(5), waiter)
            .await
            .expect("the waiter is released")
            .unwrap()
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
        until_set(&dropped).await;
        assert!(lock_hub(&state).folders.is_empty());
        drop(hub);
    }

    /// An open started from a runtime that is already shutting down returns
    /// `Cancelled` and leaves the hub usable: the runtime drops the refused
    /// task on the spawning thread, which must not hold the hub's lock then.
    #[test]
    fn an_open_from_a_shut_down_runtime_leaves_the_hub_usable() {
        // The hub's state alone: a `WatchHub` would lock it again when the
        // test unwinds, and a deadlock would hang the test instead of failing
        // it.
        let state = Arc::new(std::sync::Mutex::new(HubState::default()));
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let handle = runtime.handle().clone();
        runtime.shutdown_background();
        let (done, outcome) = std::sync::mpsc::channel();
        std::thread::spawn({
            let state = Arc::clone(&state);
            move || {
                let _entered = handle.enter();
                let opened = futures::executor::block_on(hub_watch(
                    &state,
                    "omni://server/hub/".into(),
                    BearerIdentity::default(),
                    open_once(stalled_open(Arc::default(), Arc::default())),
                ));
                let _ = done.send(opened.map(drop));
            }
        });
        let error = outcome
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("the open returns rather than deadlocking the hub")
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Cancelled, "{error:?}");
        let hub_state = state.try_lock().expect("no thread holds the hub's lock");
        assert!(hub_state.folders.is_empty());
    }

    /// Install `bearer` as a grant from a credential of `origin` would, such
    /// as a refresh token kept from the bundle that first brought that origin.
    fn install_minted_bearer(
        transport: &crate::transport::OmniverseStorageTransport,
        bearer: &str,
        origin: u64,
    ) {
        let state = transport.auth_state();
        assert!(
            state.install_minted_tokens_with_commit_if_identity_unchanged(
                bearer.into(),
                None,
                None,
                None,
                state.identity_generation(),
                origin,
                || {},
            )
        );
    }

    /// Until the hub holds exactly one slot, for `prefix` under `identity`.
    async fn until_only_slot(
        backend: &OmniverseStorageBackend,
        prefix: &str,
        identity: BearerIdentity,
    ) {
        let key = (prefix.to_owned(), identity);
        tokio::time::timeout(std::time::Duration::from_secs(60), async {
            loop {
                {
                    let hub = lock_hub(&backend.watch_hub.state);
                    if hub.folders.len() == 1 && hub.folders.contains_key(&key) {
                        return;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the folder's only slot is the current identity's");
    }

    async fn until_hub_empty(backend: &OmniverseStorageBackend) {
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while !lock_hub(&backend.watch_hub.state).folders.is_empty() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("the hub empties after the last watch drops");
    }

    /// A watch that shared a folder's open but resumes only after the folder
    /// has moved its watches to another identity's stream and retired looks
    /// its slot up again and opens a fresh stream, rather than ending at once
    /// with no error or joining a stream its bearer did not open.
    #[tokio::test(start_paused = true)]
    async fn a_waiter_that_resumes_after_its_folder_retired_opens_afresh() {
        let prefix = "omni://server/retired-open/";
        let (moved, _moved_closed) = trickle("omni://server/retired-open/moved.usd");
        let (fresh, _fresh_closed) = trickle("omni://server/retired-open/fresh.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::FailAfter(std::time::Duration::from_millis(300), broker_cancel()),
            },
            moved,
            fresh,
        ]);
        let requests = probe.requests.clone();
        let bearers = probe.bearers.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let first = try_open_probe_watch(&backend, prefix);
        let late = try_open_probe_watch(&backend, prefix);
        tokio::pin!(first, late);
        assert!(futures::poll!(&mut first).is_pending());
        assert!(
            futures::poll!(&mut late).is_pending(),
            "both share one open"
        );
        let mut first = first
            .await
            .expect("the first watch opens")
            .into_stream()
            .boxed();
        install_supplied_bearer(&transport, "retired-open-other");
        let moved_to = transport.auth_state().bearer_with_identity().1;
        // The folder moves its watch to the new identity's stream and retires.
        assert!(matches!(
            next_pushed(&mut first).await,
            Some(Ok(BackendChangeEvent::Lapsed { since: None }))
        ));
        assert_created(
            &next_pushed(&mut first)
                .await
                .expect("the moved watch delivers"),
            "omni://server/retired-open/moved.usd",
        );
        assert!(
            lock_hub(&backend.watch_hub.state)
                .folders
                .contains_key(&(prefix.to_owned(), moved_to))
        );

        let mut late = late
            .await
            .expect("the late watch opens")
            .into_stream()
            .boxed();
        assert_created(
            &next_pushed(&mut late)
                .await
                .expect("the late watch delivers"),
            "omni://server/retired-open/fresh.usd",
        );
        assert_eq!(*requests.lock().unwrap(), vec![None, None, None]);
        assert_eq!(
            *bearers.lock().unwrap(),
            vec![
                Some(format!("Bearer {TEST_BEARER}")),
                Some("Bearer retired-open-other".to_owned()),
                Some(format!("Bearer {TEST_BEARER}")),
            ],
            "the late watch's fresh stream carries its own bearer"
        );
        drop((first, late));
        until_hub_empty(&backend).await;
        server_task.abort();
    }

    /// A watch that outlives its connection's hub and opens a fresh stream for
    /// another principal resumes that stream with the token it issues: the
    /// token belongs to the principal its subscription was opened for, not
    /// to the slot the folder was first registered under.
    #[tokio::test(start_paused = true)]
    async fn a_watch_past_its_hub_resumes_the_stream_it_opened_for_a_new_principal() {
        let prefix = "omni://server/hubless/";
        let cancelled_after = |frames| ProbeAnswer::Serve {
            frames,
            end: ProbeEnd::FailAfter(std::time::Duration::from_millis(300), broker_cancel()),
        };
        let (live, _closed) = trickle("omni://server/hubless/a.usd");
        let probe = ReconnectProbe::scripted(vec![
            cancelled_after(Vec::new()),
            cancelled_after(vec![token_frame("principal-b-token")]),
            live,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let mut watch = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        drop(backend);
        // An interactive sign-in installs another principal's bearer.
        transport
            .auth_state()
            .replace_tokens("hubless-principal-b".into(), None, None)
            .await;
        assert!(
            matches!(
                next_pushed(&mut watch).await,
                Some(Ok(BackendChangeEvent::Lapsed { since: None }))
            ),
            "the fresh stream for the new principal is one gap"
        );
        assert_created(
            &next_pushed(&mut watch)
                .await
                .expect("the resumed stream delivers"),
            "omni://server/hubless/a.usd",
        );
        assert_eq!(
            *requests.lock().unwrap(),
            vec![None, None, Some("principal-b-token".to_owned())],
            "the new principal's stream resumes with its own token"
        );
        server_task.abort();
    }

    /// A quiet folder (no reconnect token) whose bearer changes identity at
    /// every broker cancel, and comes back to an earlier identity, keeps one
    /// stream and one slot, under the current identity. Each move hands the
    /// watch to the new stream directly, so no relay chain or cycle builds up,
    /// the retired folders leave the hub, and the watch hears one `Lapsed`
    /// per move and then the live stream's events.
    #[tokio::test(start_paused = true)]
    async fn a_quiet_folder_through_identity_changes_keeps_one_stream_and_slot() {
        let prefix = "omni://server/rotating/";
        let cancelled = || ProbeAnswer::Serve {
            frames: Vec::new(),
            end: ProbeEnd::FailAfter(std::time::Duration::from_millis(300), broker_cancel()),
        };
        let (live, _closed) = trickle("omni://server/rotating/a.usd");
        let probe = ReconnectProbe::scripted(vec![cancelled(), cancelled(), cancelled(), live]);
        let requests = probe.requests.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;
        let auth = transport.auth_state().clone();

        let mut watch = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        let x = auth.bearer_with_identity().1;
        install_supplied_bearer(&transport, "rotating-z");
        let z = auth.bearer_with_identity().1;
        until_only_slot(&backend, prefix, z).await;
        // A refresh token kept from the first bundle brings its identity back.
        install_minted_bearer(&transport, "rotating-x", x.supplied);
        assert_eq!(auth.bearer_with_identity().1, x);
        until_only_slot(&backend, prefix, x).await;
        install_supplied_bearer(&transport, "rotating-w");
        let w = auth.bearer_with_identity().1;
        until_only_slot(&backend, prefix, w).await;

        for _ in 0..3 {
            assert!(
                matches!(
                    next_pushed(&mut watch).await,
                    Some(Ok(BackendChangeEvent::Lapsed { since: None }))
                ),
                "each move is one gap"
            );
        }
        assert_created(
            &next_pushed(&mut watch)
                .await
                .expect("the live stream delivers"),
            "omni://server/rotating/a.usd",
        );
        assert_eq!(*requests.lock().unwrap(), vec![None, None, None, None]);
        drop(watch);
        until_hub_empty(&backend).await;
        server_task.abort();
    }

    /// A folder resumed onto another identity's bearer, whose bearer then
    /// returns to the identity it is registered under and whose token is
    /// refused, opens a fresh stream of its own: one `Lapsed`, then live
    /// events, never a subscription to itself.
    #[tokio::test(start_paused = true)]
    async fn a_folder_back_on_its_registered_identity_reopens_its_own_stream() {
        let prefix = "omni://server/returning/";
        let first = "omni://server/returning/first.usd";
        let resumed = "omni://server/returning/resumed.usd";
        let (live, _closed) = trickle("omni://server/returning/a.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("token-1"), event_frame(first)],
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Serve {
                frames: vec![token_frame("token-2"), event_frame(resumed)],
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Refuse(tonic::Status::invalid_argument("stale reconnect token")),
            live,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;
        let auth = transport.auth_state().clone();

        let mut watch = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        let registered = auth.bearer_with_identity().1;
        assert_created(&next_pushed(&mut watch).await.expect("open"), first);
        install_supplied_bearer(&transport, "returning-other");
        assert_created(&next_pushed(&mut watch).await.expect("resumed"), resumed);
        install_minted_bearer(&transport, "returning-again", registered.supplied);
        assert!(
            matches!(
                next_pushed(&mut watch).await,
                Some(Ok(BackendChangeEvent::Lapsed { since: None }))
            ),
            "the refused token is one gap"
        );
        assert_created(
            &next_pushed(&mut watch)
                .await
                .expect("the fresh stream delivers"),
            "omni://server/returning/a.usd",
        );
        assert_eq!(
            *requests.lock().unwrap(),
            vec![
                None,
                Some("token-1".to_owned()),
                Some("token-2".to_owned()),
                None
            ]
        );
        until_only_slot(&backend, prefix, registered).await;
        drop(watch);
        until_hub_empty(&backend).await;
        server_task.abort();
    }

    /// A folder resumed onto another identity's bearer that later loses its
    /// stream and has its token refused joins that identity's shared stream,
    /// rather than opening a second fresh subscription beside it.
    #[tokio::test(start_paused = true)]
    async fn a_resumed_folder_that_cannot_resume_again_joins_the_shared_stream() {
        let prefix = "omni://server/migrated/";
        let first = "omni://server/migrated/first.usd";
        let resumed = "omni://server/migrated/resumed.usd";
        let (shared, _closed) = trickle("omni://server/migrated/shared.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("move-token"), event_frame(first)],
                end: ProbeEnd::Hold,
            },
            ProbeAnswer::Serve {
                frames: vec![event_frame(resumed)],
                end: ProbeEnd::FailAfter(std::time::Duration::from_millis(300), broker_cancel()),
            },
            shared,
            ProbeAnswer::Refuse(tonic::Status::invalid_argument("stale reconnect token")),
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let mut migrated = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        assert_created(&next_pushed(&mut migrated).await.expect("open"), first);
        install_supplied_bearer(&transport, "migrated-bearer");
        assert_created(&next_pushed(&mut migrated).await.expect("resumed"), resumed);
        let own = open_probe_watch(&backend, prefix).await;

        assert!(
            matches!(
                next_pushed(&mut migrated).await,
                Some(Ok(BackendChangeEvent::Lapsed { since: None }))
            ),
            "joining the shared stream is one gap"
        );
        assert_created(
            &next_pushed(&mut migrated)
                .await
                .expect("the shared stream delivers"),
            "omni://server/migrated/shared.usd",
        );
        assert_eq!(
            *requests.lock().unwrap(),
            vec![
                None,
                Some("move-token".to_owned()),
                None,
                Some("move-token".to_owned())
            ],
            "one fresh stream for the identity, shared"
        );
        until_only_slot(
            &backend,
            prefix,
            transport.auth_state().bearer_with_identity().1,
        )
        .await;
        drop((migrated, own));
        until_hub_empty(&backend).await;
        server_task.abort();
    }

    /// Watches waiting on a folder's open share its failure; a watch after the
    /// failure starts a fresh open, and the failed folder leaves no slot.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn concurrent_first_watches_share_a_refused_open() {
        let prefix = "omni://server/refused-open/";
        let (answer, _closed) = trickle("omni://server/refused-open/a.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::RefuseAfter(
                std::time::Duration::from_millis(200),
                tonic::Status::permission_denied("not yet"),
            ),
            answer,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;

        let opened =
            futures::future::join_all((0..4).map(|_| try_open_probe_watch(&backend, prefix))).await;
        for result in &opened {
            assert_eq!(
                result.as_ref().err().map(Error::code),
                Some(ErrorCode::PermissionDenied)
            );
        }
        assert_eq!(requests.lock().unwrap().len(), 1, "one open for all four");
        assert!(lock_hub(&backend.watch_hub.state).folders.is_empty());

        let mut fresh = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        assert_created(
            &next_pushed(&mut fresh)
                .await
                .expect("the fresh open delivers"),
            "omni://server/refused-open/a.usd",
        );
        assert_eq!(requests.lock().unwrap().len(), 2);
        assert_eq!(lock_hub(&backend.watch_hub.state).folders.len(), 1);
        drop(fresh);
        assert!(
            lock_hub(&backend.watch_hub.state).folders.is_empty(),
            "the last watch takes its folder's slot with it"
        );
        server_task.abort();
    }

    /// A bridge task that stops without ending the watch, here because the
    /// runtime running it shut down, still ends every subscriber's stream, and
    /// a later watch opens a fresh stream rather than joining the dead one.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_watch_whose_runtime_shut_down_ends_and_the_next_opens_afresh() {
        let prefix = "omni://server/runtime-gone/";
        let (answer, _closed) = trickle("omni://server/runtime-gone/a.usd");
        let probe = ReconnectProbe::scripted(vec![
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Hold,
            },
            answer,
        ]);
        let requests = probe.requests.clone();
        let (backend, server_task, _) = probe_backend(probe).await;
        let backend = Arc::new(backend);

        let opener = Arc::clone(&backend);
        let orphan = tokio::task::spawn_blocking(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let watch = runtime.block_on(open_probe_watch(&opener, prefix));
            drop(runtime);
            watch
        })
        .await
        .unwrap();
        // Read as a pushed stream, so a watch that never ends fails the test
        // instead of holding a blocking worker the runtime waits for.
        let mut orphan = orphan.into_stream().boxed();
        let mut items = Vec::new();
        while let Some(item) = next_pushed(&mut orphan).await {
            items.push(item);
        }
        assert_ends_with(&items, ErrorCode::Cancelled);

        let mut fresh = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        assert_created(
            &next_pushed(&mut fresh)
                .await
                .expect("the fresh watch delivers"),
            "omni://server/runtime-gone/a.usd",
        );
        assert_eq!(requests.lock().unwrap().len(), 2);
        server_task.abort();
    }

    /// A stream that died at once during a bearer move still counts toward
    /// the failure streak, though the move then waits out the replacement's
    /// open: the streak is measured to the end the stream reported.
    #[tokio::test(start_paused = true)]
    async fn a_stream_lost_during_a_bearer_move_counts_toward_the_streak() {
        let prefix = "omni://server/moved-loss/";
        let mut script = vec![
            ProbeAnswer::Serve {
                frames: vec![token_frame("moved-token")],
                end: ProbeEnd::Fail(broker_cancel()),
            },
            ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::FailAfter(std::time::Duration::from_secs(1), broker_cancel()),
            },
            // The replacement on the new bearer outlasts its open timeout.
            ProbeAnswer::RefuseAfter(
                WATCH_REPLACEMENT_OPEN_TIMEOUT * 2,
                tonic::Status::unavailable("slow"),
            ),
        ];
        for _ in 0..WATCH_RECONNECT_ATTEMPTS * 2 {
            script.push(ProbeAnswer::Serve {
                frames: Vec::new(),
                end: ProbeEnd::Fail(broker_cancel()),
            });
        }
        let probe = ReconnectProbe::scripted(script);
        let requests = probe.requests.clone();
        let (backend, server_task, transport) = probe_backend(probe).await;

        let mut watch = open_probe_watch(&backend, prefix)
            .await
            .into_stream()
            .boxed();
        while requests.lock().unwrap().len() < 2 {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        // A refresh for the same principal moves the resumed stream.
        transport
            .auth_state()
            .install_tokens("watch-bridge-refreshed-bearer".into(), None, None)
            .await;
        let mut items = Vec::new();
        while let Some(item) =
            tokio::time::timeout(std::time::Duration::from_secs(3600), watch.next())
                .await
                .expect("the watch ends")
        {
            items.push(item);
        }
        assert_ends_with(&items, ErrorCode::Internal);
        // The first stream's loss, the moved stream's, then four more: the
        // sixth consecutive loss ends the watch.
        let seen = requests.lock().unwrap().clone();
        assert_eq!(
            seen.len(),
            WATCH_RECONNECT_ATTEMPTS as usize + 2,
            "{seen:?}"
        );
        server_task.abort();
    }

    #[test]
    fn a_quiet_folder_sheds_the_senders_of_dropped_watches() {
        let subscribers = WatchSubscribers::default();
        let _kept = subscribers.attach(std::sync::Weak::new()).unwrap();
        for _ in 0..8 {
            drop(subscribers.attach(std::sync::Weak::new()).unwrap());
        }
        // The kept watch and the one dropped since the last attach.
        assert_eq!(subscribers.lock().senders.len(), 2);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn other_internal_end_stays_terminal() {
        let prefix = "omni://server/other-internal/";
        let probe = ReconnectProbe::scripted(vec![ProbeAnswer::Serve {
            frames: vec![token_frame("other-token")],
            end: ProbeEnd::Fail(tonic::Status::internal("something else")),
        }]);
        let requests = probe.requests.clone();
        let (stream, server_task) = watch_with_probe(probe, prefix).await;

        let items = drain(stream).await;
        assert_eq!(items.len(), 1, "{items:?}");
        assert_ends_with(&items, ErrorCode::Internal);
        assert_eq!(requests.lock().unwrap().len(), 1);
        server_task.abort();
    }

    /// A watch's end is logged before any watch can see it: a caller that
    /// drains its stream to the terminal item and then reads the log finds the
    /// WARN. The seam runs at the moment each watch is handed the end.
    #[test]
    fn a_watch_end_is_logged_before_a_watch_receives_it() {
        captured_events();
        let prefix = Url::parse("omni://server/log-before-delivery/").unwrap();
        let subscribers = WatchSubscribers::default();
        let mut receiver = subscribers.attach(std::sync::Weak::new()).unwrap();
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let observed = std::rc::Rc::clone(&seen);
        let observed_prefix = prefix.to_string();
        WATCH_END_DELIVERED.with(|hook| {
            *hook.borrow_mut() = Some(Box::new(move || {
                observed
                    .borrow_mut()
                    .push(watch_end_warnings(&observed_prefix).len());
            }));
        });
        end_watch(
            &subscribers,
            &prefix,
            Error::new(ErrorCode::Transient, "the watch gave up"),
        );
        WATCH_END_DELIVERED.with(|hook| hook.borrow_mut().take());
        assert_eq!(
            *seen.borrow(),
            [1],
            "the WARN for the end must already be logged when the watch is handed it"
        );
        match receiver.try_recv() {
            Ok(Err(error)) => assert_eq!(error.code(), ErrorCode::Transient),
            other => panic!("expected the end as the watch's last item, got {other:?}"),
        }
        assert_eq!(watch_end_warnings(prefix.as_str()).len(), 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn terminal_watch_end_logs_warn_with_prefix_and_code() {
        let events = captured_events();
        let still_down = || ProbeAnswer::Serve {
            frames: Vec::new(),
            end: ProbeEnd::Fail(tonic::Status::unavailable("still down")),
        };
        let first_then_unavailable = || ProbeAnswer::Serve {
            frames: vec![token_frame("log-token")],
            end: ProbeEnd::Fail(tonic::Status::unavailable("connection reset")),
        };
        let exhausted = std::iter::once(first_then_unavailable())
            .chain((0..WATCH_RECONNECT_ATTEMPTS).map(|_| still_down()))
            .collect();
        let cases = [
            (
                "omni://reader:watch-prefix-secret@server/log-terminal/",
                vec![ProbeAnswer::Serve {
                    frames: vec![token_frame("log-token")],
                    end: ProbeEnd::Fail(tonic::Status::permission_denied("denied")),
                }],
                ErrorCode::PermissionDenied,
            ),
            (
                "omni://reader:watch-prefix-secret@server/log-exhausted/",
                exhausted,
                ErrorCode::Transient,
            ),
            (
                "omni://reader:watch-prefix-secret@server/log-reopen-refused/",
                vec![
                    first_then_unavailable(),
                    ProbeAnswer::Refuse(tonic::Status::permission_denied("revoked")),
                ],
                ErrorCode::PermissionDenied,
            ),
        ];
        for (prefix, script, code) in cases {
            let probe = ReconnectProbe::scripted(script);
            let bearers = probe.bearers.clone();
            let (stream, server_task) = watch_with_probe(probe, prefix).await;
            let items = drain(stream).await;
            assert_ends_with(&items, code);
            assert!(
                bearers
                    .lock()
                    .unwrap()
                    .contains(&Some(format!("Bearer {TEST_BEARER}"))),
                "the subscription must carry the test bearer for the leak check to mean anything"
            );
            let warnings = watch_end_warnings(prefix);
            assert_eq!(warnings.len(), 1, "{prefix}: {warnings:?}");
            assert!(
                warnings[0].contains(&format!("code={code:?}")),
                "{prefix}: {warnings:?}"
            );
            server_task.abort();
        }
        for line in events.lines() {
            assert!(!line.contains(TEST_BEARER), "bearer leaked: {line}");
            assert!(
                !line.contains(PREFIX_SECRET),
                "prefix userinfo leaked: {line}"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn dropping_a_watch_logs_no_warn() {
        captured_events();
        let prefix = "omni://server/log-drop/";
        let address = "omni://server/log-drop/tick.usd";
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let probe = ReconnectProbe::scripted(vec![ProbeAnswer::Serve {
            frames: vec![token_frame("drop-token")],
            end: ProbeEnd::Trickle {
                address,
                closed: closed.clone(),
            },
        }]);
        let (stream, server_task) = watch_with_probe(probe, prefix).await;

        let (stream, items) = take_items(stream, 1).await;
        assert_created(&items[0], address);
        drop(stream);
        // Dropping the consumer stops the bridge, which closes the stream.
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while !closed.load(std::sync::atomic::Ordering::SeqCst) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("dropping the consumer closes its server stream within five seconds");
        assert_eq!(watch_end_warnings(prefix), Vec::<String>::new());
        server_task.abort();
    }
}

/// RAII abort guard for in-flight multipart uploads.
struct MultipartAborter {
    transport: OmniverseStorageTransport,
    destination: String,
    upload_id: String,
    armed: bool,
}

impl MultipartAborter {
    fn disarm(mut self) {
        self.armed = false;
    }

    async fn abort_now(self) {
        let mut this = self;
        if !this.armed {
            return;
        }
        this.armed = false;
        // Disarming happens before the RPC, so `Drop` will not warn for us and
        // a discarded failure here would be the last chance to see the orphan.
        // The upload id comes from the continuation while the destination is
        // derived from the authorized address, so a service that binds the two
        // rejects an abort whose continuation was minted for another object.
        let upload_id = std::mem::take(&mut this.upload_id);
        match this.transport.fileobject_client().await {
            Ok(mut client) => {
                if let Err(status) = client
                    .abort_multipart_upload(fo::AbortMultipartUploadRequest {
                        upload_id: upload_id.clone(),
                        destination_resource_address: std::mem::take(&mut this.destination),
                    })
                    .await
                {
                    tracing::warn!(
                        target: "ovstorage.omniverse_storage_service.write_redirect",
                        upload_id = %UploadIdPrefix(&upload_id),
                        code = ?status.code(),
                        "omniverse-storage-service: AbortMultipartUpload failed; \
                         server-side garbage collection should reclaim parts"
                    );
                }
            }
            Err(err) => tracing::warn!(
                target: "ovstorage.omniverse_storage_service.write_redirect",
                upload_id = %UploadIdPrefix(&upload_id),
                error = %err,
                "omniverse-storage-service: could not reach the service to abort a \
                 multipart upload; server-side garbage collection should reclaim parts"
            ),
        }
    }
}

/// Bounds an upload id before it reaches a log field. The broker's client-driven
/// RPC authenticates the continuation, but the Layer SPI does not: a direct SPI
/// caller or an unsealed host can choose the id because its only plugin-level
/// integrity check is a kind tag. An unbounded copy would let that caller choose
/// how *large* a WARN record it can trigger. A prefix is enough to correlate
/// with the service's own records. On an unsealed route the retained prefix is
/// still caller-chosen, so treat it as untrusted text in any log consumer that
/// interprets escape sequences.
struct UploadIdPrefix<'a>(&'a str);

impl std::fmt::Display for UploadIdPrefix<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        const KEEP: usize = 24;
        match self.0.char_indices().nth(KEEP) {
            Some((cut, _)) => write!(f, "{}…", &self.0[..cut]),
            None => f.write_str(self.0),
        }
    }
}

impl Drop for MultipartAborter {
    fn drop(&mut self) {
        // Sync drop can't issue an async abort. The on-success path calls
        // `disarm()`; on-error paths above call `abort_now().await` before
        // dropping. If we hit Drop while still armed (panic, early return
        // we missed), log so the orphan upload is visible.
        if self.armed {
            tracing::warn!(
                target: "ovstorage.omniverse_storage_service.write_redirect",
                upload_id = %UploadIdPrefix(&self.upload_id),
                "omniverse-storage-service: multipart aborter dropped while armed; \
                 server-side garbage collection should reclaim parts"
            );
        }
    }
}

#[cfg(test)]
mod multipart_sizing_tests {
    use super::*;

    /// Mirror `part_redirect`'s balanced split rule so the
    /// assertions match what the host would actually send on the
    /// wire. Distribute the remainder as +1 across the first parts
    /// — `[base+1, base+1, ..., base, base]`.
    fn part_sizes(size: u64, total_parts: u32) -> Vec<u64> {
        let total = total_parts as u64;
        let base = size / total;
        let remainder = size % total;
        (0..total_parts)
            .map(|i| {
                if (i as u64) < remainder {
                    base + 1
                } else {
                    base
                }
            })
            .collect()
    }

    /// Reviewer's concrete case: 11-byte upload with `min=5`, no
    /// other constraints. A naive `total_parts = ceil(11/5) = 3` would
    /// make `part_redirect` produce 4/4/3 — the last part
    /// violates `min`. The right answer is a single 11-byte part
    /// (or 6/5); pick the smallest viable count to minimize
    /// per-part overhead.
    #[test]
    fn min_only_size_11_min_5_picks_single_part() {
        let total = compute_total_parts(11, Some(5), None, None).expect("constraints satisfiable");
        assert_eq!(total, 1);
        let parts = part_sizes(11, total);
        assert_eq!(parts, vec![11]);
        assert!(
            parts.iter().all(|&p| p >= 5),
            "every part must be >= min=5; got {parts:?}",
        );
    }

    /// `max_parts_number` on its own must not force a split. With
    /// no other constraints, a single part is fine.
    #[test]
    fn max_parts_only_picks_single_part_when_no_size_constraint() {
        let total = compute_total_parts(11, None, None, Some(4)).expect("constraints satisfiable");
        assert_eq!(total, 1);
    }

    /// `max_parts_number` actively constrains: 11 bytes, max=3,
    /// max_parts=2 → we'd want 4 parts to fit under max=3, but
    /// max_parts=2 says we can only have 2 parts. Constraints are
    /// jointly unsatisfiable (no way to have 2 parts of size <=3
    /// covering 11 bytes); fail loudly.
    #[test]
    fn unsatisfiable_constraints_error() {
        let err = compute_total_parts(11, None, Some(3), Some(2))
            .expect_err("max=3, max_parts=2 can't cover 11 bytes");
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    /// `min=max` doesn't divide evenly: 11 bytes, min=max=5 →
    /// ceil(11/5)=3 parts of <=5, but floor(11/5)=2 parts of >=5;
    /// unsatisfiable.
    #[test]
    fn min_equal_max_non_multiple_errors() {
        let err = compute_total_parts(11, Some(5), Some(5), None)
            .expect_err("size=11, min=max=5 is unsatisfiable");
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    /// All three constraints in harmony: 11 bytes, min=5, max=10,
    /// max_parts=2. Both bounds agree on 2 parts (6, 5).
    #[test]
    fn all_three_constraints_pick_two_parts() {
        let total =
            compute_total_parts(11, Some(5), Some(10), Some(2)).expect("constraints satisfiable");
        assert_eq!(total, 2);
        let parts = part_sizes(11, total);
        assert_eq!(parts, vec![6, 5]);
        assert!(parts.iter().all(|&p| (5..=10).contains(&p)));
    }

    /// Existing-shape regression: 2 MiB upload, min=1, max=1 MiB,
    /// max_parts=2 (the test mock's hardcoded values). Expect 2
    /// equal 1 MiB parts.
    #[test]
    fn existing_two_mib_two_parts_matches_prior_behavior() {
        let size = 2 * 1024 * 1024;
        let total = compute_total_parts(size, Some(1), Some(1024 * 1024), Some(2))
            .expect("constraints satisfiable");
        assert_eq!(total, 2);
        let parts = part_sizes(size, total);
        assert_eq!(parts, vec![1024 * 1024, 1024 * 1024]);
    }

    /// `Some(0)` is treated as "unconstrained" — matches the proto's
    /// optional-but-uint convention.
    #[test]
    fn zero_constraint_is_unconstrained() {
        let total =
            compute_total_parts(11, Some(0), Some(0), Some(0)).expect("zero means unconstrained");
        assert_eq!(total, 1);
    }

    /// No constraints at all → single-part upload.
    #[test]
    fn no_constraints_picks_single_part() {
        let total = compute_total_parts(11, None, None, None).expect("unconstrained");
        assert_eq!(total, 1);
    }

    /// Small object with max_size present: 100 bytes, min=10, max=40,
    /// max_parts=3. min_parts_by_size = ceil(100/40)=3, max_parts=3.
    /// total=3 → 100/3 = 33 with remainder 1, so parts of 34, 33, 33,
    /// all in [10,40].
    #[test]
    fn medium_object_three_parts_all_in_range() {
        let total =
            compute_total_parts(100, Some(10), Some(40), Some(3)).expect("constraints satisfiable");
        assert_eq!(total, 3);
        let parts = part_sizes(100, total);
        assert_eq!(parts, vec![34, 33, 33]);
        assert!(parts.iter().all(|&p| (10..=40).contains(&p)));
    }

    /// size=16, min=5, max=6 forces total=3, but ceil(16/3)=6 leaves
    /// the last part at 4 (below min). The balanced split 6/5/5 stays
    /// within [5,6].
    #[test]
    fn size_16_min_5_max_6_balanced_split_avoids_under_min_last_part() {
        let total =
            compute_total_parts(16, Some(5), Some(6), None).expect("constraints satisfiable");
        assert_eq!(total, 3);
        let parts = part_sizes(16, total);
        assert_eq!(
            parts,
            vec![6, 5, 5],
            "balanced split must keep every part in [min, max]; \
             ceil(size/total) would have produced 6/6/4 with the last below min=5",
        );
        assert_eq!(parts.iter().sum::<u64>(), 16);
        assert!(
            parts.iter().all(|&p| (5..=6).contains(&p)),
            "every part must satisfy 5 <= p <= 6; got {parts:?}",
        );
    }

    /// `compute_total_parts` must guard the `as u32` cast: a huge
    /// upload with a small max and no other constraints would
    /// otherwise truncate silently.
    #[test]
    fn parts_count_overflowing_u32_errors() {
        // 5 * 2^32 bytes with max=1 → 5 * 2^32 parts > u32::MAX.
        let huge = 5u64 << 32;
        let err = compute_total_parts(huge, None, Some(1), None)
            .expect_err("more than u32::MAX parts must be refused");
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    /// Realistic S3-shaped backend (min=5 MiB, max=5 GiB): a 10 GiB
    /// upload with the OLD smallest-count algorithm produced 2 parts
    /// of 5 GiB (terrible for retry granularity and parallelism).
    /// The target-based algorithm aims for ~32 MiB parts and picks
    /// 320, giving real parallelism without exceeding the max.
    #[test]
    fn s3_shaped_10gib_upload_uses_target_part_size() {
        let mib = 1024 * 1024u64;
        let gib = 1024 * mib;
        let total = compute_total_parts(10 * gib, Some(5 * mib), Some(5 * gib), None)
            .expect("constraints satisfiable");
        // 10 GiB / 32 MiB = 320.
        assert_eq!(total, 320);
        let parts = part_sizes(10 * gib, total);
        // Every part should be ~32 MiB (within [5 MiB, 5 GiB]).
        assert!(
            parts.iter().all(|&p| (5 * mib..=5 * gib).contains(&p)),
            "every part must be in [5 MiB, 5 GiB]; got len={} first={} last={}",
            parts.len(),
            parts[0],
            parts[parts.len() - 1],
        );
        assert_eq!(parts.iter().sum::<u64>(), 10 * gib);
    }

    /// max_parts cap dominates the target: a 500 GiB upload with
    /// S3-like (min=5 MiB, max=5 GiB) and max_parts=10000 (S3's
    /// real cap) — the target wants 16000 parts but we clamp to
    /// 10000 parts of ~50 MiB.
    #[test]
    fn s3_shaped_500gib_upload_clamps_to_max_parts() {
        let mib = 1024 * 1024u64;
        let gib = 1024 * mib;
        let total = compute_total_parts(500 * gib, Some(5 * mib), Some(5 * gib), Some(10_000))
            .expect("constraints satisfiable");
        assert_eq!(total, 10_000);
        let parts = part_sizes(500 * gib, total);
        // Every part ~50 MiB, all within [5 MiB, 5 GiB].
        assert!(parts.iter().all(|&p| (5 * mib..=5 * gib).contains(&p)));
        assert_eq!(parts.iter().sum::<u64>(), 500 * gib);
    }

    /// Tight `[min, max]` ranges should still respect the hard
    /// `min_parts_for_max_size` lower bound even when the target
    /// part size lands above max. Reviewer's case: target wants
    /// 1 part of 16 bytes (target=32 MiB > 16), but max=6 forces
    /// 3 parts.
    #[test]
    fn target_clamped_up_to_min_parts_when_max_is_tight() {
        let total = compute_total_parts(16, Some(5), Some(6), None).expect("satisfiable");
        // 32 MiB target / 16 byte upload would naively be 1, but
        // ceil(16/6) = 3 dominates.
        assert_eq!(total, 3);
    }
}

#[cfg(test)]
mod metadata_stash_failure_tests {
    use super::*;

    /// Every cause, so a new one cannot be added without being classified.
    const ALL: &[MetadataStashFailure] = &[
        MetadataStashFailure::ClientUnavailable,
        MetadataStashFailure::UnimplementedKeys,
        MetadataStashFailure::KeysRefused,
    ];

    /// **The property this whole structure exists for.** A cause whose keys
    /// were refused `Unimplemented` must not name `update_metadata` as the
    /// remedy: that call issues the very RPC that just refused them, so the
    /// instruction never terminates.
    ///
    /// The property is deliberately narrow. No remedy can promise the call
    /// SUCCEEDS — `KeysRefused` covers permanent statuses like
    /// `PermissionDenied` too. What is provable, and enforced here, is that a
    /// cause is never given an action known to repeat its own refusal.
    ///
    /// Asserted on the typed remedy, not on the hint's wording. An earlier
    /// version of this test checked that phrases appeared in the English, and
    /// a reviewer showed several plausible-but-wrong hints that satisfied it —
    /// including one that recommended retrying in a loop. A substring check
    /// constrains spelling; this constrains the decision.
    #[test]
    fn no_cause_names_a_remedy_that_provably_repeats_its_refusal() {
        assert_eq!(ALL.len(), 3, "a cause was added without being classified");
        for &cause in ALL {
            let remedy = cause.remedy();
            if cause == MetadataStashFailure::UnimplementedKeys {
                assert!(
                    !remedy.names_update_metadata_as_the_remedy(),
                    "{cause:?} carries {remedy:?}, which tells the caller to \
                     retry a call that just refused these keys",
                );
                assert_eq!(remedy, Remedy::NoneAvailableHere);
            } else {
                assert!(
                    remedy.names_update_metadata_as_the_remedy(),
                    "{cause:?} has no proof that update_metadata repeats, so \
                     it must name it as the action to take",
                );
            }
        }
    }

    /// The instruction is a pure function of the remedy, so a cause cannot
    /// carry text that disagrees with its own classification. Pin that: the
    /// hint must END with the remedy's instruction verbatim.
    ///
    /// This is what stops the substring theatre from coming back — there is no
    /// per-cause instruction to get wrong, only the mapping above.
    #[test]
    fn every_hint_ends_with_its_remedys_instruction_verbatim() {
        for &cause in ALL {
            // Read the hint off the ERROR the production constructor builds.
            // Composing it here instead would assert a property of `format!`:
            // `format!("{a} {b}").ends_with(b)` holds for any two strings, so
            // the check would pass however `partial_metadata_error` behaved.
            let err = partial_metadata_error(1, 1, cause, "boom");
            let hint = err.next_action().expect("a hint is attached").to_string();
            assert!(
                hint.ends_with(cause.remedy().instruction()),
                "{cause:?} hint does not end with its remedy's instruction: {hint}",
            );
            assert!(
                hint.starts_with(cause.situation()),
                "{cause:?} hint does not open with its situation: {hint}",
            );
            // The situation states the durable fact; the remedy states the
            // action. Only the remedy may mention re-issuing, and only to
            // forbid it. A plain exclusion: the earlier `||` form had a left
            // side that was always true, so it never evaluated anything.
            assert!(
                !cause.situation().to_ascii_lowercase().contains("re-issue"),
                "{cause:?} situation must leave the remedy to the remedy: {}",
                cause.situation(),
            );
        }
    }

    #[test]
    fn address_based_remedies_warn_about_versionless_repair() {
        for cause in [
            MetadataStashFailure::ClientUnavailable,
            MetadataStashFailure::KeysRefused,
        ] {
            let err = partial_metadata_error(1, 1, cause, "boom");
            let hint = err.next_action().expect("a hint is attached");
            assert!(hint.contains("only if the supplied address's metadata scope is acceptable"));
            assert!(hint.contains(
                "At a bare address this stores versionless keys that can remain visible after later overwrites"
            ));
            assert!(hint.contains("external serialization does not make this version-exact"));
            assert!(hint.contains(
                "Version-exact repair requires the committed version's metadata URI, which this error does not carry"
            ));
        }
    }

    /// Every remedy must steer away from the destructive action, whichever
    /// cause it is attached to.
    #[test]
    fn every_remedy_forbids_re_issuing_the_write() {
        for remedy in [
            Remedy::ApplyWithUpdateMetadata,
            Remedy::StatThenApplyMissing,
            Remedy::NoneAvailableHere,
        ] {
            let text = remedy.instruction();
            assert!(
                text.contains("Do not re-issue the write"),
                "{remedy:?} does not steer away from re-issuing the write: {text}",
            );
        }
    }

    /// Outcomes are shared, remedies are not — which is why the remedy is not
    /// derived from the outcome. Pin both so a future edit cannot go back to
    /// deriving one from the other.
    #[test]
    fn two_causes_share_an_outcome_and_need_different_remedies() {
        assert_eq!(
            MetadataStashFailure::ClientUnavailable.outcome(),
            MetadataStashFailure::UnimplementedKeys.outcome(),
            "the premise of keying remedies on the cause is that these collide",
        );
        assert_ne!(
            MetadataStashFailure::ClientUnavailable.remedy(),
            MetadataStashFailure::UnimplementedKeys.remedy(),
            "two causes with one outcome must not share one remedy",
        );
        assert_eq!(
            MetadataStashFailure::KeysRefused.outcome(),
            StageOutcome::Unknown,
        );
    }

    /// The payload a caller acts on, per cause.
    #[test]
    fn every_cause_produces_a_partial_completion_with_its_outcome() {
        for &cause in ALL {
            let err = partial_metadata_error(1, 2, cause, "boom");
            assert_eq!(err.code(), ErrorCode::PartialCompletion);
            assert!(!err.code().retryable(), "{cause:?} must not be retryable");
            match err.context() {
                Some(ErrorContext::Partial {
                    completed,
                    failed,
                    failed_outcome,
                    rollback,
                }) => {
                    assert_eq!(*completed, PartialStage::ObjectData);
                    assert_eq!(*failed, PartialStage::UserMetadata);
                    assert_eq!(*failed_outcome, cause.outcome(), "{cause:?}");
                    assert_eq!(*rollback, RollbackEffect::DestroysRequestedWork);
                }
                other => panic!("{cause:?} produced {other:?}"),
            }
            let hint = err.next_action().expect("a hint is attached");
            assert!(
                hint.ends_with(cause.remedy().instruction()),
                "{cause:?} hint lost its remedy instruction",
            );
        }
    }
}

#[cfg(test)]
mod redirect_product_identity_tests {
    use super::*;

    #[test]
    fn read_redirect_declares_resource_identity_as_strong() {
        let redirect = fo::Redirect {
            redirect_target_url: "https://signed.example/blob?sig=abc".into(),
            ..Default::default()
        };
        let identity = "identity:omni://server/path".to_string();
        let read = build_read_redirect(redirect.clone(), Some(identity.clone()), None);
        assert_eq!(read.response_parsing.declared_etag, Some(identity));
        assert_eq!(read.response_parsing.etag_strength, EtagStrength::Strong);
        assert_eq!(read.response_parsing.etag_header, None);

        let read = build_read_redirect(redirect, None, None);
        assert_eq!(read.response_parsing.declared_etag, None);
        assert_eq!(read.response_parsing.etag_header, None);
    }

    fn header(name: &str, value: &str) -> fo::Header {
        fo::Header {
            name: name.into(),
            value: value.into(),
        }
    }

    fn target() -> ResolvedTarget {
        ResolvedTarget {
            backend_id: ovstorage_plugin::BackendId("test".into()),
            resolved_address: Url::parse("omni://server/path").unwrap(),
        }
    }

    /// The token leads the `User-Agent` of every redirect the host follows.
    /// Server-stamped headers are kept, and a `User-Agent` the server chose is
    /// prefixed rather than replaced. Without a declaration nothing is added.
    #[test]
    fn the_product_token_leads_read_and_write_redirects() {
        #[allow(deprecated)]
        let redirect = fo::Redirect {
            redirect_target_url: "https://signed.example/blob?sig=abc".into(),
            method: String::new(),
            additional_headers: vec![header("x-amz-server-side-encryption", "AES256")],
        };
        let read = build_read_redirect(redirect.clone(), None, Some("Kit/107.1"));
        assert_eq!(
            read.request.headers,
            vec![
                (
                    "x-amz-server-side-encryption".to_string(),
                    "AES256".to_string()
                ),
                ("User-Agent".to_string(), "Kit/107.1".to_string()),
            ]
        );
        let plain = build_read_redirect(redirect, None, None);
        assert_eq!(
            plain.request.headers,
            vec![(
                "x-amz-server-side-encryption".to_string(),
                "AES256".to_string()
            )]
        );

        let props = fo::WriteRedirectProperties {
            redirect_target_url: "https://signed.example/upload".into(),
            method: fo::UploadMethod::Put as i32,
            additional_headers: vec![header("user-agent", "server-chosen/1")],
            completion_header_names: vec!["ETag".into()],
        };
        let write = redirect_from_props(&target(), 16, &props, Some("Kit/107.1"));
        assert_eq!(
            write.request.headers,
            vec![(
                "user-agent".to_string(),
                "Kit/107.1 server-chosen/1".to_string()
            )]
        );
        let part = part_redirect(&target(), 16, &props, 1, 3, Some("Kit/107.1"));
        assert_eq!(part.request.headers, write.request.headers);
        let plain = redirect_from_props(&target(), 16, &props, None);
        assert_eq!(
            plain.request.headers,
            vec![("user-agent".to_string(), "server-chosen/1".to_string())]
        );
    }
}

#[cfg(test)]
mod list_backed_stat_tests {
    //! The route advertises `wants_list_backed_stat`, so a metadata cache may
    //! answer a plain object `stat` from the parent folder's listing. That is
    //! metadata-correct only while a listing entry carries the same identity
    //! fields a `stat` of the object reports (plugin-storage CONFORMANCE.md).
    use super::*;
    use ovstorage_services_protos::google::protobuf::Timestamp;

    const ADDRESS: &str = "omniverse://server/dir/scene.usd";

    fn resource(identity: &str, size: u64, seconds: i64, nanos: i32) -> fo::ResourceInfo {
        fo::ResourceInfo {
            resource_identity: Some(fo::ResourceIdentity {
                encoded_identity: identity.into(),
            }),
            metadata: Some(fo::Metadata {
                data_object_size: Some(size),
                last_modified_timestamp: Some(Timestamp { seconds, nanos }),
            }),
        }
    }

    #[test]
    fn the_route_offers_list_backed_stat() {
        let capabilities = crate::factory::descriptor_capabilities();
        assert!(capabilities.supports_list);
        assert!(capabilities.wants_list_backed_stat);
    }

    #[test]
    fn a_listing_entry_reports_what_a_stat_of_the_object_does() {
        let info = resource("identity-1", 17, 1_700_000_000, 250_000_000);
        let from_stat = object_info_from(Url::parse(ADDRESS).unwrap(), &info);
        let mut pending = decode_list_stat_frame(
            ff::ListStatResponse {
                subfolder_addresses: Vec::new(),
                entries: vec![ff::ListItem {
                    resource_address: ADDRESS.into(),
                    resource_info: Some(info),
                }],
            },
            false,
            false,
        );
        assert_eq!(pending.len(), 1);
        let entry = pending.pop_front().unwrap();
        assert!(
            entry.metadata_address.is_none(),
            "a plain listing fetches no metadata"
        );
        let from_list = entry.info;
        assert_eq!(from_list.address, from_stat.address);
        assert_eq!(from_list.kind, from_stat.kind);
        assert_eq!(from_list.etag, from_stat.etag);
        assert_eq!(from_list.etag_strength, from_stat.etag_strength);
        assert_eq!(from_list.size, from_stat.size);
        assert_eq!(from_list.mtime, from_stat.mtime);
        assert_eq!(from_list.version, from_stat.version);
        assert_eq!(from_list.versioned_address, from_stat.versioned_address);
        assert!(
            from_list.mtime.is_some(),
            "the listing carries the modification time"
        );
        assert_eq!(from_list.etag.as_deref(), Some("identity-1"));
    }
}
