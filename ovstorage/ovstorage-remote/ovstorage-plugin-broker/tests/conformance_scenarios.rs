// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Registry-as-spec conformance pass for the broker-client plugin
//! (RFC-0066): iterate every named scenario in
//! `ovstorage_plugin_test::ScenarioRegistry::with_defaults()` and either
//! DRIVE it against the plugin or SKIP it with a concrete reason.
//! Recorder-based `expected_calls` verification is test-backend-only, so
//! driven scenarios assert the observable outcome (success shape or the
//! exact `failure_contract` error code) and push
//! `ScenarioReport::passed`.
//!
//! Hermetic setup: the plugin is stood up through
//! `BrokerClientBackend::new_for_tests` against an in-process
//! [`ScriptedTransport`] (the same seam `tests/precondition.rs` and the
//! `layer.rs` unit tests use) — no network, no external processes.
//!
//! The broker-client plugin is a *faithful forwarder* of the Backend SPI
//! over the broker wire: capability enforcement, type-mismatch
//! classification, and data-preservation semantics live in the broker
//! daemon / whichever upstream backend it dispatches to. What IS
//! plugin-observable — and what the outcome map pins — is that each
//! op is exactly one transport RPC, that options (`if_dest`,
//! `recursive`, pagination) cross the plugin boundary intact, and that
//! the daemon's typed error codes and error contexts surface verbatim.
//! Scenarios whose essence is a plugin-side self-gate the forwarder
//! deliberately lacks (or an upstream-enforced invariant a scripted
//! transport could only echo) skip visibly.
//!
//! Capability gating follows the plugin's real capability channel: the
//! broker publishes a `Capabilities` profile on its address roots, the
//! scripted transport publishes one such profile, and every scenario's
//! `required_capabilities` / `required_profile` are checked against it
//! before a driver is considered (`has_real_directories` is not
//! advertised, so the `DirectoriesReal` scenarios gate off).

// Identity scenarios are the exception to the scripted forwarding fixtures:
// support/identity.rs supplies a state-backed upstream and drives the real
// broker Layer in inline, streamed, and HTTP-redirect delivery modes.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage_broker_protocol::{
    BrokerClientTransport, BrokerClientWatchDirectoryStream, error_to_status, status_to_error,
};
use ovstorage_plugin::{
    AccessDecision, AccessOps, AddressRoot, AddressVisibility, BackendId, Body, Capabilities,
    ChecksumSet, ConfigLayer, CopyOptions, CreateDirectoryOptions, DeleteDirectoryOptions,
    DeleteOptions, Error, ErrorCode, ErrorContext, IfDestExists, ListOptions, ListStream,
    ListVersionsOptions, ObjectInfo, ObjectKind, ReadOptions, ReadResult, RedirectResultBatch,
    RenameOptions, ResolvedTarget, Result, RouteSource, StatOptions, UpdateMetadataOptions, Url,
    UserMetadata, WatchDirectoryOptions, WriteOptions, WriteRedirectBatch, WriteResult, WriteStep,
    address,
};
use ovstorage_plugin_broker::{BrokerClientBackend, new_layer_for_tests};
use ovstorage_plugin_test::{
    ConformanceReport, OutcomePin, Scenario, ScenarioOutcomeMap, ScenarioRegistry, ScenarioReport,
    ScenarioRunner,
};

#[path = "support/identity.rs"]
mod identity;

// === Scripted in-process broker transport ===

/// The `Capabilities` profile the scripted broker publishes on its root.
/// The broker wire carries every conditional-op knob verbatim
/// (`if_match` / `if_source` / `if_dest`, `recursive`, pagination), so
/// the published profile advertises the conditional/copy/rename/redirect
/// families. `has_real_directories` stays false: directory semantics are
/// whatever the upstream behind the daemon provides — the wire itself
/// carries no real-directory guarantee.
fn broker_published_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_write_redirect = true;
    caps.supports_delete = true;
    caps.supports_if_match_delete = true;
    caps.supports_list = true;
    caps.supports_recursive_list = true;
    caps.supports_create_directory = true;
    caps.supports_delete_directory = true;
    caps.supports_no_overwrite_write = true;
    caps.supports_if_match_write = true;
    caps.supports_server_side_copy = true;
    caps.supports_server_side_rename = true;
    caps.supports_copy = true;
    caps.supports_rename = true;
    caps.supports_atomic_rename = true;
    caps.supports_version_listing = true;
    caps
}

fn canned_info(address: &Url, kind: ObjectKind, size: Option<u64>) -> ObjectInfo {
    ObjectInfo {
        etag_strength: Default::default(),
        address: address.clone(),
        kind,
        etag: Some("etag-1".into()),
        version: None,
        size,
        mtime: None,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// Models the broker daemon: records every RPC in dispatch order,
/// captures the options that crossed the wire for fidelity assertions,
/// and refuses a method with a scripted typed error when told to (the
/// stand-in for a daemon-side refusal such as the no-overwrite
/// `AlreadyExists`).
#[derive(Default)]
struct ScriptedTransport {
    calls: Mutex<Vec<&'static str>>,
    refusals: Mutex<HashMap<&'static str, Error>>,
    write_options: Mutex<Option<WriteOptions>>,
    rename_options: Mutex<Option<RenameOptions>>,
    delete_options: Mutex<Vec<DeleteOptions>>,
    list_options: Mutex<Vec<ListOptions>>,
}

impl ScriptedTransport {
    /// Script `method` to refuse with `code` (after recording the call —
    /// the RPC did reach the wire).
    fn refuse(&self, method: &'static str, code: ErrorCode) {
        self.refusals.lock().unwrap().insert(
            method,
            Error::new(code, format!("scripted broker refusal on {method}")),
        );
    }

    /// Script `method` to refuse with `code` carrying `context`, the shape
    /// of a daemon refusal whose upstream backend attached one.
    fn refuse_with_context(&self, method: &'static str, code: ErrorCode, context: ErrorContext) {
        self.refusals.lock().unwrap().insert(
            method,
            Error::new(code, format!("scripted broker refusal on {method}")).with_context(context),
        );
    }

    /// A scripted refusal crosses the status codec the two ends of the gRPC
    /// transport apply (`error_to_status` in the daemon, `status_to_error`
    /// in the client), so the backend receives what a daemon refusal
    /// decodes to.
    fn record(&self, method: &'static str) -> Result<()> {
        self.calls.lock().unwrap().push(method);
        if let Some(refusal) = self.refusals.lock().unwrap().get(method) {
            return Err(status_to_error(error_to_status(refusal.clone())));
        }
        Ok(())
    }

    fn calls(&self) -> Vec<&'static str> {
        self.calls.lock().unwrap().clone()
    }

    fn last_write_options(&self) -> Option<WriteOptions> {
        self.write_options.lock().unwrap().clone()
    }

    fn last_rename_options(&self) -> Option<RenameOptions> {
        self.rename_options.lock().unwrap().clone()
    }

    fn observed_delete_options(&self) -> Vec<DeleteOptions> {
        self.delete_options.lock().unwrap().clone()
    }

    fn observed_list_options(&self) -> Vec<ListOptions> {
        self.list_options.lock().unwrap().clone()
    }
}

#[async_trait]
impl BrokerClientTransport for ScriptedTransport {
    async fn list_address_roots(&self) -> Result<Vec<AddressRoot>> {
        self.record("list_address_roots")?;
        Ok(vec![AddressRoot {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            case_insensitive: false,
            address: address::parse("broker://host/").expect("root parses"),
            display_name: None,
            backend_kind: "broker".into(),
            connection_id: None,
            capabilities: broker_published_capabilities(),
            source: RouteSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            visibility: AddressVisibility::Visible,
            user_metadata: UserMetadata::new(),
        }])
    }

    async fn stat(&self, address: Url, _options: StatOptions) -> Result<ObjectInfo> {
        self.record("stat")?;
        Ok(canned_info(&address, ObjectKind::File, Some(0)))
    }

    async fn read(&self, address: Url, _options: ReadOptions) -> Result<ReadResult> {
        self.record("read")?;
        Ok(ReadResult::Stream {
            stream: Box::pin(futures::stream::empty()),
            info: canned_info(&address, ObjectKind::File, Some(0)),
        })
    }

    async fn write(&self, address: Url, body: Body, options: WriteOptions) -> Result<WriteStep> {
        // Capture the options BEFORE the scripted refusal: they reached the
        // wire either way, and the refused drivers assert on them.
        *self.write_options.lock().unwrap() = Some(options);
        self.record("write")?;
        let size = match &body {
            Body::Bytes(bytes) => Some(bytes.len() as u64),
            _ => None,
        };
        Ok(WriteStep::Done(WriteResult {
            info: canned_info(&address, ObjectKind::File, size),
        }))
    }

    async fn write_redirect(
        &self,
        _address: Url,
        _options: WriteOptions,
    ) -> Result<WriteRedirectBatch> {
        self.record("write_redirect")?;
        Ok(WriteRedirectBatch {
            continuation: Vec::new(),
            redirects: Vec::new(),
        })
    }

    async fn continue_write(
        &self,
        address: Url,
        _redirects: WriteRedirectBatch,
        _results: RedirectResultBatch,
    ) -> Result<WriteStep> {
        self.record("continue_write")?;
        Ok(WriteStep::Done(WriteResult {
            info: canned_info(&address, ObjectKind::File, None),
        }))
    }

    async fn delete(&self, _address: Url, options: DeleteOptions) -> Result<()> {
        // Same as `write`: capture before a scripted refusal.
        self.delete_options.lock().unwrap().push(options);
        self.record("delete")?;
        Ok(())
    }

    /// Server-shaped streams, exactly as the daemon would return them: the
    /// flat listing folds one marker + one file; the recursive listing
    /// surfaces the nested file.
    async fn list(&self, prefix: Url, options: ListOptions) -> Result<ListStream> {
        self.record("list")?;
        self.list_options.lock().unwrap().push(options.clone());
        let item = |suffix: &str, kind: ObjectKind| {
            canned_info(
                &prefix.join(suffix).expect("scripted key joins"),
                kind,
                Some(0),
            )
        };
        let items = if options.recursive {
            vec![
                item("a.txt", ObjectKind::File),
                item("team/file.txt", ObjectKind::File),
            ]
        } else {
            vec![
                item("team/", ObjectKind::DirectoryMarker),
                item("a.txt", ObjectKind::File),
            ]
        };
        Ok(Box::pin(futures::stream::iter(items.into_iter().map(Ok))))
    }

    async fn list_versions(
        &self,
        _address: Url,
        _options: ListVersionsOptions,
    ) -> Result<ListStream> {
        self.record("list_versions")?;
        Ok(Box::pin(futures::stream::empty()))
    }

    async fn get_latest_version(&self, address: Url) -> Result<ObjectInfo> {
        self.record("get_latest_version")?;
        Ok(canned_info(&address, ObjectKind::File, Some(0)))
    }

    async fn watch_directory_with_cancel(
        &self,
        _prefix: Url,
        _opts: WatchDirectoryOptions,
        _cancel: Option<ovstorage_plugin::CancellationToken>,
    ) -> Result<BrokerClientWatchDirectoryStream> {
        self.record("watch_directory")?;
        Ok(Box::new(std::iter::empty()))
    }

    async fn create_directory(
        &self,
        address: Url,
        _options: CreateDirectoryOptions,
    ) -> Result<ObjectInfo> {
        self.record("create_directory")?;
        Ok(canned_info(&address, ObjectKind::Directory, None))
    }

    async fn delete_directory(
        &self,
        _address: Url,
        _options: DeleteDirectoryOptions,
    ) -> Result<()> {
        self.record("delete_directory")?;
        Ok(())
    }

    async fn copy(
        &self,
        _source: Url,
        destination: Url,
        _options: CopyOptions,
    ) -> Result<WriteResult> {
        self.record("copy")?;
        Ok(WriteResult {
            info: canned_info(&destination, ObjectKind::File, Some(0)),
        })
    }

    async fn rename(&self, _source: Url, _destination: Url, options: RenameOptions) -> Result<()> {
        // Same as `write`: capture before the scripted refusal.
        *self.rename_options.lock().unwrap() = Some(options);
        self.record("rename")?;
        Ok(())
    }

    async fn update_metadata(
        &self,
        address: Url,
        _options: UpdateMetadataOptions,
    ) -> Result<ObjectInfo> {
        self.record("update_metadata")?;
        Ok(canned_info(&address, ObjectKind::File, Some(0)))
    }

    async fn check_access(&self, _address: Url, _operations: AccessOps) -> Result<AccessDecision> {
        self.record("check_access")?;
        Ok(AccessDecision {
            allowed: true,
            denied_ops: AccessOps::default(),
            reason: None,
        })
    }
}

// === Helpers ===

fn scripted_backend() -> (BrokerClientBackend, Arc<ScriptedTransport>) {
    let transport = Arc::new(ScriptedTransport::default());
    let backend = BrokerClientBackend::new_for_tests(
        "https://broker.example.com",
        transport.clone() as Arc<dyn BrokerClientTransport>,
    );
    (backend, transport)
}

fn target(addr: &str) -> ResolvedTarget {
    ResolvedTarget {
        backend_id: BackendId(format!("broker:test:{addr}")),
        resolved_address: address::parse(addr).expect("address parses"),
    }
}

fn pass(scenario: &Scenario) -> ScenarioReport {
    ScenarioReport::passed(scenario, Vec::new())
}

fn fail(scenario: &Scenario, reason: String) -> ScenarioReport {
    ScenarioReport::failed(scenario, reason, Vec::new())
}

/// `true` iff the broker-published profile advertises `name`. Unknown
/// capability names (a future registry addition) read as unsupported, so
/// the scenario skips visibly instead of driving vacuously.
fn capability_supported(caps: &Capabilities, name: &str) -> bool {
    match name {
        "supports_no_overwrite_write" => caps.supports_no_overwrite_write,
        "supports_if_match_write" => caps.supports_if_match_write,
        "supports_copy" => caps.supports_copy,
        "supports_rename" => caps.supports_rename,
        "supports_server_side_copy" => caps.supports_server_side_copy,
        "supports_server_side_rename" => caps.supports_server_side_rename,
        "supports_atomic_rename" => caps.supports_atomic_rename,
        "supports_write_redirect" => caps.supports_write_redirect,
        "supports_watch_directory" => caps.supports_watch_directory,
        "supports_list" => caps.supports_list,
        "has_real_directories" => caps.has_real_directories,
        _ => false,
    }
}

/// The skip reason when `scenario`'s `required_capabilities` are not in
/// the broker-published profile, or `None` when the gate passes.
fn capability_gap(scenario: &Scenario, caps: &Capabilities) -> Option<String> {
    let missing: Vec<&str> = scenario
        .required_capabilities
        .iter()
        .copied()
        .filter(|name| !capability_supported(caps, name))
        .collect();
    (!missing.is_empty()).then(|| {
        format!(
            "requires {:?}-profile capabilities {missing:?} that the broker's published \
             roots do not advertise (the broker-client forwards the upstream profile \
             verbatim and adds none of its own)",
            scenario.required_profile
        )
    })
}

#[test]
fn copy_rename_gates_follow_availability_not_mechanism() {
    let registry = ScenarioRegistry::with_defaults();
    for available in [false, true] {
        for server_side in [false, true] {
            let mut caps = Capabilities::empty();
            caps.supports_no_overwrite_write = true;
            caps.supports_copy = available;
            caps.supports_rename = available;
            caps.supports_server_side_copy = server_side;
            caps.supports_server_side_rename = server_side;
            for name in [
                "copy-to-self-preserves-content",
                "rename-no-overwrite-existing",
            ] {
                let scenario = registry.get(name).unwrap();
                assert_eq!(
                    capability_gap(scenario, &caps).is_none(),
                    available,
                    "{name}: available={available}, server_side={server_side}",
                );
            }
        }
    }
}

// === Driven scenarios ===

/// stat → exactly one forwarded RPC, materializing an ObjectInfo.
async fn drive_stat_basic_objectinfo(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    let info = match backend
        .stat(
            target("broker://host/obj.txt"),
            StatOptions::default(),
            None,
        )
        .await
    {
        Ok(info) => info,
        Err(err) => return fail(scenario, format!("stat failed: {err}")),
    };
    if info.kind != ObjectKind::File {
        return fail(scenario, format!("expected File kind, got {:?}", info.kind));
    }
    if transport.calls() != ["stat"] {
        return fail(
            scenario,
            format!("stat must be exactly one RPC, saw {:?}", transport.calls()),
        );
    }
    pass(scenario)
}

/// The daemon's typed `NotFound` surfaces verbatim — no local retry, no
/// code remapping — from exactly one RPC.
async fn drive_stat_not_found(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    transport.refuse("stat", ErrorCode::NotFound);
    match backend
        .stat(
            target("broker://host/missing.txt"),
            StatOptions::default(),
            None,
        )
        .await
    {
        Err(err) if err.code() == ErrorCode::NotFound => {
            if transport.calls() != ["stat"] {
                return fail(
                    scenario,
                    format!(
                        "the refused stat must be exactly one RPC (no local retry), saw {:?}",
                        transport.calls()
                    ),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!("expected NotFound on stat, got {:?}: {err}", err.code()),
        ),
        Ok(info) => fail(scenario, format!("stat unexpectedly succeeded: {info:?}")),
    }
}

/// Read of an empty object surfaces the daemon's streamed shape intact:
/// a `ReadResult::Stream` that yields zero bytes, from one RPC.
async fn drive_read_streamed_empty(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    let result = match backend
        .read(
            target("broker://host/empty.txt"),
            ReadOptions::default(),
            None,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("read failed: {err}")),
    };
    let mut stream = match result {
        ReadResult::Stream { stream, info } => {
            if info.kind != ObjectKind::File {
                return fail(scenario, format!("expected File kind, got {:?}", info.kind));
            }
            stream
        }
        other => return fail(scenario, format!("expected a streamed read, got {other:?}")),
    };
    let mut total = 0usize;
    while let Some(chunk) = stream.next().await {
        match chunk {
            Ok(bytes) => total += bytes.len(),
            Err(err) => return fail(scenario, format!("stream chunk failed: {err}")),
        }
    }
    if total != 0 {
        return fail(
            scenario,
            format!("empty read must stream zero bytes, got {total}"),
        );
    }
    if transport.calls() != ["read"] {
        return fail(
            scenario,
            format!("read must be exactly one RPC, saw {:?}", transport.calls()),
        );
    }
    pass(scenario)
}

/// Zero-byte write completes inline: one forwarded RPC whose
/// `WriteStep::Done` unwraps to the final `WriteResult`.
async fn drive_write_done_inline(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    let result = match backend
        .write(
            target("broker://host/inline.txt"),
            Vec::new(),
            WriteOptions::default(),
            None,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("write failed: {err}")),
    };
    if result.info.size != Some(0) {
        return fail(
            scenario,
            format!(
                "inline write must report size 0, got {:?}",
                result.info.size
            ),
        );
    }
    if transport.calls() != ["write"] {
        return fail(
            scenario,
            format!(
                "inline write must be exactly one RPC, saw {:?}",
                transport.calls()
            ),
        );
    }
    pass(scenario)
}

/// write then delete both succeed, one forwarded RPC each, in order.
async fn drive_delete_existing_object(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    if let Err(err) = backend
        .write(
            target("broker://host/victim.txt"),
            Vec::new(),
            WriteOptions::default(),
            None,
        )
        .await
    {
        return fail(scenario, format!("seed write failed: {err}"));
    }
    if let Err(err) = backend
        .delete(
            target("broker://host/victim.txt"),
            DeleteOptions::default(),
            None,
        )
        .await
    {
        return fail(scenario, format!("delete failed: {err}"));
    }
    if transport.calls() != ["write", "delete"] {
        return fail(
            scenario,
            format!(
                "write + delete must be exactly two RPCs in order, saw {:?}",
                transport.calls()
            ),
        );
    }
    pass(scenario)
}

/// `IfDestExists::Fail` rides the wire verbatim and the daemon's
/// `AlreadyExists` refusal surfaces exactly, from one RPC.
async fn drive_write_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    transport.refuse("write", ErrorCode::AlreadyExists);
    let outcome = backend
        .write(
            target("broker://host/existing.txt"),
            Vec::new(),
            WriteOptions {
                if_dest: IfDestExists::Fail,
                ..WriteOptions::default()
            },
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::AlreadyExists => {
            if transport.calls() != ["write"] {
                return fail(
                    scenario,
                    format!(
                        "the refused no-overwrite write must be exactly one RPC, saw {:?}",
                        transport.calls()
                    ),
                );
            }
            let observed = transport.last_write_options();
            if !matches!(
                observed.as_ref().map(|opts| &opts.if_dest),
                Some(IfDestExists::Fail)
            ) {
                return fail(
                    scenario,
                    format!("IfDestExists::Fail must cross the wire intact, saw {observed:?}"),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected AlreadyExists on the no-overwrite refusal, got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(result) => fail(
            scenario,
            format!(
                "no-overwrite write unexpectedly succeeded: {:?}",
                result.info
            ),
        ),
    }
}

/// A stale `IfDestExists::MatchEtag` rides the wire verbatim and the
/// daemon's `PreconditionFailed` surfaces with the identity context it
/// carries: the etag the target holds. The refused write is the last RPC,
/// so the plugin neither retries without the guard nor sends any other
/// mutation after the refusal. The stale verdict belongs to the upstream
/// backend behind the daemon; the plugin's part is to deliver the guard and
/// return the refusal whole.
async fn drive_write_if_match_stale(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    let seeded = match backend
        .write(
            target("broker://host/guarded.txt"),
            b"seed".to_vec(),
            WriteOptions::default(),
            None,
        )
        .await
    {
        Ok(result) => result,
        Err(err) => return fail(scenario, format!("seed write failed: {err}")),
    };
    let Some(held) = seeded.info.etag else {
        return fail(scenario, "the seed write must report an etag".into());
    };
    let stale = "stale-etag";
    if held == stale {
        return fail(
            scenario,
            format!("the guard must name an etag the target does not hold, both are {held:?}"),
        );
    }
    transport.refuse_with_context(
        "write",
        ErrorCode::PreconditionFailed,
        ErrorContext::Identity {
            new_etag: Some(held.clone()),
        },
    );
    let err = match backend
        .write(
            target("broker://host/guarded.txt"),
            b"replacement".to_vec(),
            WriteOptions {
                if_dest: IfDestExists::MatchEtag(stale.into()),
                ..WriteOptions::default()
            },
            None,
        )
        .await
    {
        Err(err) => err,
        Ok(result) => {
            return fail(
                scenario,
                format!("stale-etag write unexpectedly succeeded: {:?}", result.info),
            );
        }
    };
    if err.code() != ErrorCode::PreconditionFailed {
        return fail(
            scenario,
            format!(
                "expected PreconditionFailed on the stale-etag write, got {:?}: {err}",
                err.code()
            ),
        );
    }
    let expected = ErrorContext::Identity {
        new_etag: Some(held),
    };
    if err.context() != Some(&expected) {
        return fail(
            scenario,
            format!(
                "the refusal must carry the daemon's identity context {expected:?}, saw {:?}",
                err.context()
            ),
        );
    }
    if transport.calls() != ["write", "write"] {
        return fail(
            scenario,
            format!(
                "the seed and the refused write must be the only RPCs (no retry, no other \
                 mutation), saw {:?}",
                transport.calls()
            ),
        );
    }
    let observed = transport.last_write_options();
    if !matches!(
        observed.as_ref().map(|opts| &opts.if_dest),
        Some(IfDestExists::MatchEtag(etag)) if etag == stale
    ) {
        return fail(
            scenario,
            format!("IfDestExists::MatchEtag must cross the wire intact, saw {observed:?}"),
        );
    }
    pass(scenario)
}

/// Deleting a target nothing wrote answers `Ok(())` on each leg from
/// exactly one forwarded delete RPC with its options intact: no existence
/// probe runs ahead of the delete, so absence never becomes a plugin-made
/// `NotFound`. The guarded leg runs where the published root advertises
/// `supports_if_match_delete`. Whether a missing target is a success is
/// decided by the upstream backend behind the daemon; the plugin's part is
/// to add nothing to that answer.
async fn drive_delete_missing_is_ok(scenario: &Scenario, caps: &Capabilities) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    let mut legs = vec![DeleteOptions::default()];
    if caps.supports_if_match_delete {
        legs.push(DeleteOptions {
            if_match: Some("etag-of-nothing".into()),
        });
    }
    for leg in &legs {
        if let Err(err) = backend
            .delete(target("broker://host/never-written.txt"), leg.clone(), None)
            .await
        {
            return fail(
                scenario,
                format!(
                    "delete of a missing target with {leg:?} must answer Ok(()), got {:?}: {err}",
                    err.code()
                ),
            );
        }
    }
    if transport.calls() != vec!["delete"; legs.len()] {
        return fail(
            scenario,
            format!(
                "each leg must be exactly one delete RPC with no probe ahead of it, saw {:?}",
                transport.calls()
            ),
        );
    }
    let observed = transport.observed_delete_options();
    if observed != legs {
        return fail(
            scenario,
            format!("DeleteOptions must cross the wire intact, sent {legs:?}, saw {observed:?}"),
        );
    }
    pass(scenario)
}

/// `RenameOptions.if_dest = Fail` rides the single rename RPC verbatim;
/// the daemon's `AlreadyExists` surfaces exactly and the plugin never
/// decomposes the refused rename into client-side copy + delete.
async fn drive_rename_no_overwrite_existing(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    transport.refuse("rename", ErrorCode::AlreadyExists);
    let outcome = backend
        .rename(
            target("broker://host/move-src.txt"),
            target("broker://host/move-dst.txt"),
            RenameOptions {
                if_dest: IfDestExists::Fail,
                ..RenameOptions::default()
            },
            None,
        )
        .await;
    match outcome {
        Err(err) if err.code() == ErrorCode::AlreadyExists => {
            if transport.calls() != ["rename"] {
                return fail(
                    scenario,
                    format!(
                        "the refused rename must be exactly one RPC (no copy/delete \
                         decomposition), saw {:?}",
                        transport.calls()
                    ),
                );
            }
            let observed = transport.last_rename_options();
            if !matches!(
                observed.as_ref().map(|opts| &opts.if_dest),
                Some(IfDestExists::Fail)
            ) {
                return fail(
                    scenario,
                    format!("IfDestExists::Fail must cross the wire intact, saw {observed:?}"),
                );
            }
            pass(scenario)
        }
        Err(err) => fail(
            scenario,
            format!(
                "expected AlreadyExists on the no-overwrite rename, got {:?}: {err}",
                err.code()
            ),
        ),
        Ok(()) => fail(
            scenario,
            "no-overwrite rename unexpectedly succeeded".into(),
        ),
    }
}

/// Drain one streamed listing from the backend for a scenario assertion.
async fn backend_list(
    backend: &BrokerClientBackend,
    prefix: &str,
    options: ListOptions,
) -> Result<Vec<ObjectInfo>> {
    let stream = backend.list_stream(target(prefix), options, None).await?;
    ovstorage_plugin::collect_complete_list_stream(stream, usize::MAX).await
}

/// One-level vs recursive listing: the `recursive` flag crosses the
/// wire verbatim on both calls, and the daemon's server-shaped streams —
/// marker folding on the flat listing, nested files on the recursive one —
/// surface unmodified (the daemon follows any upstream continuation on its
/// own stack, so the plugin never re-requests or re-paginates).
async fn drive_list_one_level_vs_recursive(scenario: &Scenario) -> ScenarioReport {
    let (backend, transport) = scripted_backend();
    let flat = match backend_list(&backend, "broker://host/dir/", ListOptions::default()).await {
        Ok(items) => items,
        Err(err) => return fail(scenario, format!("flat list failed: {err}")),
    };
    let kinds: Vec<ObjectKind> = flat.iter().map(|item| item.kind).collect();
    if kinds != vec![ObjectKind::DirectoryMarker, ObjectKind::File] {
        return fail(
            scenario,
            format!("unexpected flat listing shape: {kinds:?}"),
        );
    }
    let recursive = match backend_list(
        &backend,
        "broker://host/dir/",
        ListOptions {
            recursive: true,
            ..ListOptions::default()
        },
    )
    .await
    {
        Ok(items) => items,
        Err(err) => return fail(scenario, format!("recursive list failed: {err}")),
    };
    if !recursive
        .iter()
        .any(|item| item.address.as_str().ends_with("team/file.txt"))
    {
        return fail(scenario, "recursive list must surface nested files".into());
    }
    let observed: Vec<bool> = transport
        .observed_list_options()
        .iter()
        .map(|opts| opts.recursive)
        .collect();
    if observed != [false, true] {
        return fail(
            scenario,
            format!("the recursive flag must cross the wire verbatim, saw {observed:?}"),
        );
    }
    if transport.calls() != ["list", "list"] {
        return fail(
            scenario,
            format!(
                "the two listings must be exactly two RPCs, saw {:?}",
                transport.calls()
            ),
        );
    }
    pass(scenario)
}

async fn drive_list_stream_parity_and_cancel(scenario: &Scenario) -> ScenarioReport {
    let transport = Arc::new(ScriptedTransport::default());
    let layer = match new_layer_for_tests(transport as Arc<dyn BrokerClientTransport>).await {
        Ok(layer) => layer,
        Err(err) => return fail(scenario, format!("broker test layer setup failed: {err}")),
    };
    scenario
        .drive_list_stream_parity_and_cancel(
            layer.as_ref(),
            address::parse("broker://host/dir/").unwrap(),
        )
        .await
}

// === Registry sweep ===

#[tokio::test]
async fn conformance_scenarios_cover_the_registry() {
    // Fetch the capability profile the way the real plugin learns it: from
    // the broker's published address roots.
    let (backend, _transport) = scripted_backend();
    let published = backend
        .list_address_roots()
        .await
        .expect("the scripted broker publishes roots");
    let caps = published
        .first()
        .map(|root| root.capabilities.clone())
        .expect("the scripted broker publishes at least one root");

    let registry = ScenarioRegistry::with_defaults();
    let runner = ScenarioRunner::for_roots(&registry, std::slice::from_ref(&caps));
    let mut report = ConformanceReport::new();

    for scenario in registry.iter() {
        if let Some(gap) = capability_gap(scenario, &caps) {
            report.push(runner.skip(scenario.name, gap));
            continue;
        }
        let entry = match scenario.name {
            "pinned-read" | "byte-cache-outcome" | "strong-etag-content" => {
                identity::drive(scenario).await
            }
            "stat-basic-objectinfo" => drive_stat_basic_objectinfo(scenario).await,
            "stat-not-found" => drive_stat_not_found(scenario).await,
            "read-streamed-empty" => drive_read_streamed_empty(scenario).await,
            "read-if-match-stale" => identity::drive(scenario).await,
            "write-done-inline" => drive_write_done_inline(scenario).await,
            "write-if-match-stale" => drive_write_if_match_stale(scenario).await,
            "delete-existing-object" => drive_delete_existing_object(scenario).await,
            "delete-missing-is-ok" => drive_delete_missing_is_ok(scenario, &caps).await,
            "write-no-overwrite-existing" => drive_write_no_overwrite_existing(scenario).await,
            "rename-no-overwrite-existing" => drive_rename_no_overwrite_existing(scenario).await,
            "list-one-level-vs-recursive" => drive_list_one_level_vs_recursive(scenario).await,
            "list-stream-parity-and-cancel" => drive_list_stream_parity_and_cancel(scenario).await,
            "copy-to-self-preserves-content" => runner.skip(
                scenario.name,
                "same-key copy data preservation is enforced by whichever upstream backend \
                 the broker daemon dispatches to; the plugin forwards one copy RPC verbatim, \
                 and a scripted transport could only echo the test's own script, proving \
                 nothing about the provider",
            ),
            "metadata-unsupported-not-called" => runner.skip(
                scenario.name,
                "recorder-based negative assertion; expected_calls verification is \
                 test-backend-only",
            ),
            "capability-gate-delete-unsupported"
            | "capability-gate-write-redirect-unsupported"
            | "capability-gate-update-metadata-unsupported"
            | "capability-gate-check-access-unsupported"
            | "capability-gate-create-directory-unsupported"
            | "capability-gate-delete-directory-unsupported"
            | "capability-gate-list-versions-unsupported"
            | "capability-gate-watch-directory-unsupported" => runner.skip(
                scenario.name,
                "the broker-client plugin has no capability self-gates by design: every op \
                 forwards to the broker daemon, which owns capability enforcement and returns \
                 the typed Unsupported the plugin surfaces verbatim; there is no plugin-side \
                 refusal to observe",
            ),
            "readonly-connection-rejects-mutations" => runner.skip(
                scenario.name,
                "read-only is a broker-daemon policy advertised through published root \
                 capabilities; the plugin performs no local mutation refusal — the daemon's \
                 typed refusal forwards verbatim",
            ),
            "compat-gates-v1-capability" => runner.skip(
                scenario.name,
                "stable capability-gate scenario; driven in ovstorage's \
                 conformance_protocol_slots.rs",
            ),
            "write-redirect-commits-on-done"
            | "retry-never-replays-continue-write"
            | "protocol-slots-pass-through"
            | "materialize-unsupported-without-cache" => runner.skip(
                scenario.name,
                "host/wrapper-side protocol-slot contract; driven in ovstorage's \
                 conformance_protocol_slots.rs",
            ),
            _ => runner.skip(
                scenario.name,
                "no provider driver wired; extend tests/conformance_scenarios.rs",
            ),
        };
        report.push(entry);
    }

    eprintln!("{}", report.render_human());
    assert_eq!(
        report.entries.len(),
        registry.len(),
        "every registry scenario must be reported"
    );
    assert!(
        report.ok(),
        "conformance failures:\n{}",
        report.render_human()
    );
    assert_eq!(report.failed(), 0);

    ScenarioOutcomeMap::from_report(&report).assert_pinned(
        &registry,
        &[
            ("pinned-read", OutcomePin::Pass),
            ("byte-cache-outcome", OutcomePin::Pass),
            ("strong-etag-content", OutcomePin::Pass),
            ("capability-gate-check-access-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-create-directory-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-delete-directory-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-delete-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-list-versions-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-update-metadata-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-watch-directory-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("capability-gate-write-redirect-unsupported", OutcomePin::Skip("the broker-client plugin has no capability self-gates by design: every op forwards to the broker daemon, which owns capability enforcement and returns the typed Unsupported the plugin surfaces verbatim; there is no plugin-side refusal to observe")),
            ("compat-gates-v1-capability", OutcomePin::Skip("stable capability-gate scenario; driven in ovstorage's conformance_protocol_slots.rs")),
            ("copy-to-self-preserves-content", OutcomePin::Skip("same-key copy data preservation is enforced by whichever upstream backend the broker daemon dispatches to; the plugin forwards one copy RPC verbatim, and a scripted transport could only echo the test's own script, proving nothing about the provider")),
            ("delete-directory-on-file-type-mismatch", OutcomePin::Skip("requires DirectoriesReal-profile capabilities [\"has_real_directories\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("delete-existing-object", OutcomePin::Pass),
            ("delete-missing-is-ok", OutcomePin::Pass),
            ("delete-on-directory-type-mismatch", OutcomePin::Skip("requires DirectoriesReal-profile capabilities [\"has_real_directories\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("list-entry-fields-match-listing", OutcomePin::Skip("requires Minimal-profile capabilities [\"wants_list_backed_stat\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("list-on-file-type-mismatch", OutcomePin::Skip("requires DirectoriesReal-profile capabilities [\"has_real_directories\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("list-one-level-vs-recursive", OutcomePin::Pass),
            ("list-stream-parity-and-cancel", OutcomePin::Pass),
            ("materialize-unsupported-without-cache", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("metadata-unsupported-not-called", OutcomePin::Skip("recorder-based negative assertion; expected_calls verification is test-backend-only")),
            ("protocol-slots-pass-through", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("read-if-match-stale", OutcomePin::Pass),
            ("read-on-directory-type-mismatch", OutcomePin::Skip("requires DirectoriesReal-profile capabilities [\"has_real_directories\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("read-streamed-empty", OutcomePin::Pass),
            ("readonly-connection-rejects-mutations", OutcomePin::Skip("read-only is a broker-daemon policy advertised through published root capabilities; the plugin performs no local mutation refusal — the daemon's typed refusal forwards verbatim")),
            ("rename-no-overwrite-existing", OutcomePin::Pass),
            ("retry-never-replays-continue-write", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("stat-basic-objectinfo", OutcomePin::Pass),
            ("stat-not-found", OutcomePin::Pass),
            ("watch-concurrent-cross-prefix-no-split", OutcomePin::Skip("requires Minimal-profile capabilities [\"supports_watch_directory\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("watch-directory-option-superset", OutcomePin::Skip("requires Minimal-profile capabilities [\"supports_watch_directory\"] that the broker's published roots do not advertise (the broker-client forwards the upstream profile verbatim and adds none of its own)")),
            ("write-creates-missing-ancestors", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),
            ("write-done-inline", OutcomePin::Pass),
            ("write-if-match-stale", OutcomePin::Pass),
            ("write-no-overwrite-existing", OutcomePin::Pass),
            ("write-redirect-commits-on-done", OutcomePin::Skip("host/wrapper-side protocol-slot contract; driven in ovstorage's conformance_protocol_slots.rs")),
            ("write-redirect-nothing-observable-mid-flight", OutcomePin::Skip("no provider driver wired; extend tests/conformance_scenarios.rs")),

        ],
    );
}
