// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Named scenario registry. Each entry pins a behavior by name with
//! profile gating, capability requirements, expected calls, and a
//! failure contract. Coexists with the URL-driven `TestConfig` knobs
//! that the `tests/loaded.rs` host tests drive across the plugin FFI.

use std::collections::BTreeMap;

use futures::StreamExt as _;
use ovstorage_plugin::{
    CancellationToken, Capabilities, ChangeKindSet, ErrorCode, Layer, ListOptions, ListRequest,
    Request, Url,
};

use crate::runner::ScenarioReport;

/// Address scheme for registry-driven dispatch. Coexists with the
/// legacy `test://` scheme in [`crate::config::ADDRESS_SCHEME`].
pub const CONFORMANCE_ADDRESS_SCHEME: &str = "conformance";

/// The `capability-gate-<op>-unsupported` family: one
/// `(scenario name, gated slot)` pair per self-gated optional slot. The
/// driver disables exactly that op's capability bit
/// (`test_caps_disable = "<op>"`), invokes the op anyway, and expects a
/// typed `Unsupported` with no recorded call and no side effects.
pub const CAPABILITY_GATE_SCENARIOS: &[(&str, &str)] = &[
    ("capability-gate-delete-unsupported", "delete"),
    (
        "capability-gate-write-redirect-unsupported",
        "write_redirect",
    ),
    (
        "capability-gate-update-metadata-unsupported",
        "update_metadata",
    ),
    ("capability-gate-check-access-unsupported", "check_access"),
    (
        "capability-gate-create-directory-unsupported",
        "create_directory",
    ),
    (
        "capability-gate-delete-directory-unsupported",
        "delete_directory",
    ),
    ("capability-gate-list-versions-unsupported", "list_versions"),
    (
        "capability-gate-watch-directory-unsupported",
        "watch_directory",
    ),
];

/// One named registry entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Scenario {
    /// Registry lookup key; also the `<scenario>` segment of
    /// `conformance://<scenario>/<key>`. ASCII alnum + `_`, no
    /// leading digit.
    pub name: &'static str,
    /// `OvStorage_LayerVTable` slot names this scenario exercises.
    /// Descriptive metadata for reports and filtering only — the
    /// runner matches `expected_calls` against recorded bare method
    /// names, never this list.
    pub vtable_slots: &'static [&'static str],
    pub required_profile: Profile,
    pub required_capabilities: &'static [&'static str],
    /// `ConnectionRequest.config` keys the runner populates; manual
    /// drivers must set these or get `InvalidArgument`.
    pub required_config: &'static [&'static str],
    /// Hosts the scenario may contact. Empty = no outbound network;
    /// the loopback responder enforces the allowlist.
    pub allowed_hosts: &'static [&'static str],
    pub expected_calls: &'static [ExpectedCall],
    pub failure_contract: FailureContract,
    pub report_tags: &'static [&'static str],
}

/// Capability profile gate; scenarios pick one, hosts that don't
/// satisfy it are skipped. `#[non_exhaustive]` so adding profiles is
/// non-breaking.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Profile {
    /// stat/read/write/delete/list/create_dir/delete_dir floor.
    Minimal,
    /// `If-Match`, `If-None-Match`, `If-Modified-Since`.
    ConditionalWrites,
    /// First-class metadata on every stat/list.
    MetadataNative,
    /// Latest-version lookup returns the newest pinned version address.
    VersionsNewest,
    /// Real directory entities (no marker-folding).
    DirectoriesReal,
    /// Atomic rename; non-atomic backends fall through to copy+delete.
    AtomicRename,
    /// `watch_directory` delivers a live change stream with an explicit
    /// `Lapsed` gap signal.
    WatchDirectory,
    /// `read`/`write` may return a redirect.
    Redirects,
    /// Read may return `LocalDelegate`.
    LocalDelegate,
}

impl Profile {
    /// [`Capabilities`] the test plugin advertises for this profile.
    /// Additive over the `Minimal` floor.
    pub fn capabilities(self) -> Capabilities {
        let mut caps = Capabilities::empty();
        caps.supports_list = true;
        caps.supports_delete = true;
        caps.supports_if_match_delete = true;
        caps.supports_create_directory = true;
        caps.supports_delete_directory = true;
        caps.supports_write = true;
        caps.supports_write_stream = true;
        match self {
            Profile::Minimal => {}
            Profile::ConditionalWrites => {
                caps.supports_no_overwrite_write = true;
                caps.supports_if_match_write = true;
            }
            Profile::MetadataNative => {
                caps.supports_native_metadata_patch = true;
            }
            Profile::VersionsNewest => {
                caps.supports_version_listing = true;
            }
            Profile::DirectoriesReal => {
                caps.has_real_directories = true;
                caps.supports_recursive_list = true;
            }
            Profile::AtomicRename => {
                caps.supports_server_side_rename = true;
                caps.supports_rename = true;
                caps.supports_atomic_rename = true;
            }
            Profile::WatchDirectory => {
                caps.supports_watch_directory = true;
                caps.watch_directory_kinds = ChangeKindSet {
                    created: true,
                    modified: true,
                    deleted: true,
                    metadata_changed: true,
                };
            }
            Profile::Redirects => {
                // No dedicated capability bit; redirect path is
                // selected via `test_redirect_url`.
            }
            Profile::LocalDelegate => {
                // No capability bit; LocalDelegate is a ReadResult shape.
            }
        }
        caps
    }
}

impl Scenario {
    /// Drive the shared streamed-listing contract against `layer`.
    ///
    /// Callers seed `prefix` with at least two entries visible in each mode,
    /// then make this single call. Keeping the assertions here prevents each
    /// provider driver from subtly choosing a different repeatability or
    /// cancellation contract: a full listing must be stable across two
    /// consecutive streams, and cancellation must be terminal.
    pub async fn drive_list_stream_parity_and_cancel(
        &self,
        layer: &dyn Layer,
        prefix: Url,
    ) -> ScenarioReport {
        for recursive in [false, true] {
            let options = ListOptions {
                recursive,
                ..ListOptions::default()
            };
            let request = || {
                Request::new(ListRequest {
                    prefix: prefix.clone(),
                    options: options.clone(),
                })
            };

            let mut reference = match layer.list_stream(request(), None).await {
                Ok(stream) => stream,
                Err(error)
                    if recursive
                        && error.code() == ErrorCode::Unsupported
                        && layer
                            .root_info_for(&prefix, &Default::default(), None)
                            .await
                            .is_ok_and(|root| !root.capabilities.supports_recursive_list) =>
                {
                    return ScenarioReport::skipped(self, "recursive listing not supported".into());
                }
                Err(error) => {
                    return ScenarioReport::failed(
                        self,
                        format!("list_stream failed to open (recursive={recursive}): {error}"),
                        Vec::new(),
                    );
                }
            };
            let mut buffered = Vec::new();
            while let Some(entry) = reference.next().await {
                match entry {
                    Ok(entry) => buffered.push(entry),
                    Err(error) => {
                        return ScenarioReport::failed(
                            self,
                            format!("list_stream failed (recursive={recursive}): {error}"),
                            Vec::new(),
                        );
                    }
                }
            }
            if buffered.len() < 2 {
                return ScenarioReport::failed(
                    self,
                    format!(
                        "list-stream fixture needs at least two entries for cancellation \
                         (recursive={recursive}, got {})",
                        buffered.len()
                    ),
                    Vec::new(),
                );
            }

            let mut stream = match layer.list_stream(request(), None).await {
                Ok(stream) => stream,
                Err(error) => {
                    return ScenarioReport::failed(
                        self,
                        format!("list_stream failed to open (recursive={recursive}): {error}"),
                        Vec::new(),
                    );
                }
            };
            let mut streamed = Vec::new();
            while let Some(entry) = stream.next().await {
                match entry {
                    Ok(entry) => streamed.push(entry),
                    Err(error) => {
                        return ScenarioReport::failed(
                            self,
                            format!("list_stream failed (recursive={recursive}): {error}"),
                            Vec::new(),
                        );
                    }
                }
            }
            if streamed != buffered {
                return ScenarioReport::failed(
                    self,
                    format!(
                        "list_stream is not repeatable over an unchanged directory \
                         (recursive={recursive}): second={streamed:?}, first={buffered:?}"
                    ),
                    Vec::new(),
                );
            }

            let cancel = CancellationToken::new();
            let mut cancelled = match layer.list_stream(request(), Some(cancel.clone())).await {
                Ok(stream) => stream,
                Err(error) => {
                    return ScenarioReport::failed(
                        self,
                        format!(
                            "cancellable list_stream failed to open (recursive={recursive}): \
                             {error}"
                        ),
                        Vec::new(),
                    );
                }
            };
            match cancelled.next().await {
                Some(Ok(first)) if first == buffered[0] => {}
                Some(Ok(first)) => {
                    return ScenarioReport::failed(
                        self,
                        format!(
                            "cancellable list_stream first entry differs (recursive={recursive}): \
                             got {first:?}, expected {:?}",
                            buffered[0]
                        ),
                        Vec::new(),
                    );
                }
                Some(Err(error)) => {
                    return ScenarioReport::failed(
                        self,
                        format!(
                            "cancellable list_stream failed before cancellation \
                             (recursive={recursive}): {error}"
                        ),
                        Vec::new(),
                    );
                }
                None => {
                    return ScenarioReport::failed(
                        self,
                        format!(
                            "cancellable list_stream ended before cancellation \
                             (recursive={recursive})"
                        ),
                        Vec::new(),
                    );
                }
            }
            cancel.cancel();

            // Capacity-one ABI bridges may already have an entry queued when
            // cancellation fires. The contract is terminal at the Cancelled
            // frame: no entry may follow that frame, and the source must not
            // end normally instead of reporting cancellation.
            loop {
                match cancelled.next().await {
                    Some(Ok(_queued_before_cancel)) => continue,
                    Some(Err(error)) if error.code() == ErrorCode::Cancelled => break,
                    Some(Err(error)) => {
                        return ScenarioReport::failed(
                            self,
                            format!(
                                "list_stream cancellation returned {:?}, expected Cancelled \
                                 (recursive={recursive})",
                                error.code()
                            ),
                            Vec::new(),
                        );
                    }
                    None => {
                        return ScenarioReport::failed(
                            self,
                            format!(
                                "list_stream ended without Cancelled after cancellation \
                                 (recursive={recursive})"
                            ),
                            Vec::new(),
                        );
                    }
                }
            }
            if cancelled.next().await.is_some() {
                return ScenarioReport::failed(
                    self,
                    format!(
                        "list_stream delivered an entry after terminal cancellation \
                         (recursive={recursive})"
                    ),
                    Vec::new(),
                );
            }
        }

        ScenarioReport::passed(self, Vec::new())
    }
}

/// One entry in a scenario's `expected_calls`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExpectedCall {
    /// Vtable-slot method name, bare (e.g. `"stat"`, `"write_redirect"`).
    pub method: &'static str,
    /// Tolerates additional same-method calls in the surrounding gap.
    pub allow_extra: bool,
}

/// Failure shape the scenario expects.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FailureContract {
    Success,
    /// `method` must surface `code`; later methods aren't invoked.
    ///
    /// Only the [`ErrorCode`] is conformance-enforced. Guidance text
    /// (e.g. the type-mismatch "use delete_directory()" hints) is
    /// deliberately not pinned here: wording is implementation-specific,
    /// and pinning substrings across providers would couple the registry
    /// to each backend's phrasing. The reference implementations'
    /// messages are asserted in their own unit tests instead
    /// (`ovstorage/src/file/mod.rs`, `conformance_contracts.rs`).
    Errors {
        method: &'static str,
        code: ErrorCode,
    },
    /// Either outcome conforms: the full `expected_calls` sequence
    /// completes successfully, OR `method` refuses typed with `code`
    /// before its effect (on the refusal path, `expected_calls` entries
    /// after `method` are not required — the runner truncates the
    /// expectation there). Encodes contracts whose essence is an
    /// invariant (e.g. "no silent data loss") that both a faithful
    /// success and an upfront typed refusal satisfy.
    SuccessOrRefusal {
        method: &'static str,
        code: ErrorCode,
    },
}

/// Lookup table for runner crates. Built once, read-only afterwards.
#[derive(Clone, Debug, Default)]
pub struct ScenarioRegistry {
    by_name: BTreeMap<&'static str, Scenario>,
}

impl ScenarioRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register the harness's default scenario set.
    pub fn with_defaults() -> Self {
        let mut reg = Self::new();
        for (name, slots) in [
            ("pinned-read", &["read", "stat"][..]),
            ("byte-cache-outcome", &["read", "stat"][..]),
            (
                "strong-etag-content",
                &["write", "read", "stat", "copy", "rename", "delete"][..],
            ),
        ] {
            reg.insert(Scenario {
                name,
                vtable_slots: slots,
                required_profile: Profile::Minimal,
                required_capabilities: &[],
                required_config: &[],
                allowed_hosts: &["127.0.0.1"],
                expected_calls: &[],
                failure_contract: FailureContract::Success,
                report_tags: &["identity"],
            });
        }
        reg.insert(Scenario {
            name: "stat-basic-objectinfo",
            vtable_slots: &["stat"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "stat",
                allow_extra: false,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["stat", "smoke"],
        });
        reg.insert(Scenario {
            name: "stat-not-found",
            vtable_slots: &["stat"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "stat",
                allow_extra: false,
            }],
            failure_contract: FailureContract::Errors {
                method: "stat",
                code: ErrorCode::NotFound,
            },
            report_tags: &["stat"],
        });
        reg.insert(Scenario {
            name: "read-streamed-empty",
            vtable_slots: &["read"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "read",
                allow_extra: false,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["read", "smoke"],
        });
        // A stale caller precondition refused before yielding bytes reports
        // `PreconditionFailed` on read, as on every other verb.
        reg.insert(Scenario {
            name: "read-if-match-stale",
            vtable_slots: &["write", "read"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "read",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "read",
                code: ErrorCode::PreconditionFailed,
            },
            report_tags: &["read", "preconditions"],
        });
        reg.insert(Scenario {
            name: "write-done-inline",
            vtable_slots: &["write"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "write",
                allow_extra: false,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["write", "smoke"],
        });
        // A write creates its path. Writing to `/a/b/c` where `/a/b/` does not
        // exist succeeds on every backend: flat stores satisfy this by
        // construction, real-directory stores create the missing ancestors
        // before the commit. Deliberately not gated on `has_real_directories`.
        reg.insert(Scenario {
            name: "write-creates-missing-ancestors",
            vtable_slots: &["write"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "write",
                allow_extra: false,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["write", "directories"],
        });
        reg.insert(Scenario {
            name: "write-no-overwrite-existing",
            vtable_slots: &["write"],
            required_profile: Profile::ConditionalWrites,
            required_capabilities: &["supports_no_overwrite_write"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
            ],
            // `IfDestExists::Fail` against an existing destination is
            // documented as `AlreadyExists` (see the `IfDestExists` docs);
            // the original `Conflict` demand contradicted both the SPI
            // contract and the test backend, and was never driven.
            failure_contract: FailureContract::Errors {
                method: "write",
                code: ErrorCode::AlreadyExists,
            },
            report_tags: &["write", "preconditions"],
        });
        reg.insert(Scenario {
            name: "delete-existing-object",
            vtable_slots: &["write", "delete"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "delete",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["delete"],
        });
        // Encoded as a contract: `copy(src, src)` must NOT lose
        // data (truncating the destination before the source bytes are
        // read would zero the file out). Both
        // outcomes conform: the copy succeeds and a subsequent read
        // returns the original bytes, OR the copy refuses typed with
        // `Conflict` before touching anything (OpenDAL's `IsSameFile`
        // guard) — silent loss is what fails.
        //
        // LIMITATION: the registry pins the op shape and outcome codes;
        // byte-preservation itself is asserted by each DRIVER's readback
        // (the same division as `Errors` pinning only the code, not the
        // guidance text). A driver wiring this scenario through
        // `verify_recorded` without reading the bytes back would pass
        // vacuously on the data-safety half — drivers MUST assert the
        // post-copy content. Expressing content assertions in the
        // registry itself is a possible future extension.
        reg.insert(Scenario {
            name: "copy-to-self-preserves-content",
            vtable_slots: &["write", "copy", "read"],
            required_profile: Profile::Minimal,
            required_capabilities: &["supports_copy"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "copy",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "read",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::SuccessOrRefusal {
                method: "copy",
                code: ErrorCode::Conflict,
            },
            report_tags: &["copy", "data-safety"],
        });
        // Encoded as a contract: `RenameOptions.if_dest` is the
        // opt-in no-overwrite control (the default deliberately stays
        // POSIX overwrite); `IfDestExists::Fail` against an existing
        // destination surfaces `AlreadyExists` — the same documented
        // `IfDestExists` contract as `write-no-overwrite-existing` — and
        // the destination survives.
        reg.insert(Scenario {
            name: "rename-no-overwrite-existing",
            vtable_slots: &["write", "rename"],
            required_profile: Profile::ConditionalWrites,
            required_capabilities: &["supports_rename", "supports_no_overwrite_write"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "rename",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "rename",
                code: ErrorCode::AlreadyExists,
            },
            report_tags: &["rename", "preconditions", "data-safety"],
        });
        reg.insert(Scenario {
            name: "list-one-level-vs-recursive",
            vtable_slots: &["list_stream"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "list",
                allow_extra: true,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["list"],
        });
        reg.insert(Scenario {
            name: "list-stream-parity-and-cancel",
            vtable_slots: &["list_stream"],
            required_profile: Profile::Minimal,
            required_capabilities: &["supports_list"],
            required_config: &[],
            allowed_hosts: &[],
            // TestBackend records the backend walk as `list`. Slot coverage is
            // carried by `vtable_slots`; real-provider drivers assert outcomes
            // directly.
            expected_calls: &[ExpectedCall {
                method: "list",
                allow_extra: true,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["list", "stream", "cancellation"],
        });
        reg.insert(Scenario {
            name: "metadata-unsupported-not-called",
            vtable_slots: &[],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            // Negative assertion: no calls allowed.
            expected_calls: &[],
            failure_contract: FailureContract::Success,
            report_tags: &["capability-skip", "metadata"],
        });
        // Type-mismatch contracts: a leaf whose kind mismatches the operation
        // surfaces a typed InvalidArgument with guidance, never a
        // misleading NotFound and never a handle the caller cannot open.
        // Covers `delete`, `delete_directory`, `list` and `read`. Only
        // meaningful for backends with real directory entities.
        reg.insert(Scenario {
            name: "delete-on-directory-type-mismatch",
            vtable_slots: &["create_directory", "delete"],
            required_profile: Profile::DirectoriesReal,
            required_capabilities: &["has_real_directories"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "create_directory",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "delete",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "delete",
                code: ErrorCode::InvalidArgument,
            },
            report_tags: &["delete", "type-mismatch"],
        });
        reg.insert(Scenario {
            name: "delete-directory-on-file-type-mismatch",
            vtable_slots: &["write", "delete_directory"],
            required_profile: Profile::DirectoriesReal,
            required_capabilities: &["has_real_directories"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "delete_directory",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "delete_directory",
                code: ErrorCode::InvalidArgument,
            },
            report_tags: &["delete_directory", "type-mismatch"],
        });
        reg.insert(Scenario {
            name: "list-on-file-type-mismatch",
            vtable_slots: &["write", "list_stream"],
            required_profile: Profile::DirectoriesReal,
            required_capabilities: &["has_real_directories"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "list",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "list",
                code: ErrorCode::InvalidArgument,
            },
            report_tags: &["list", "type-mismatch"],
        });
        reg.insert(Scenario {
            name: "read-on-directory-type-mismatch",
            vtable_slots: &["create_directory", "read"],
            required_profile: Profile::DirectoriesReal,
            required_capabilities: &["has_real_directories"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "create_directory",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "read",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "read",
                code: ErrorCode::InvalidArgument,
            },
            report_tags: &["read", "type-mismatch"],
        });
        // Capability self-gate: a slot whose capability bit is false
        // returns a typed Unsupported with no side effects — and never
        // reaches the backend bodies (expected_calls is empty because the
        // layer's own gate refuses before anything records).
        for &(name, method) in CAPABILITY_GATE_SCENARIOS {
            reg.insert(Scenario {
                name,
                vtable_slots: &[],
                required_profile: Profile::Minimal,
                required_capabilities: &[],
                required_config: &[],
                allowed_hosts: &[],
                expected_calls: &[],
                failure_contract: FailureContract::Errors {
                    method,
                    code: ErrorCode::Unsupported,
                },
                report_tags: &["capability-skip", "self-gate"],
            });
        }
        // Mutations on a read-only connection are rejected by the
        // owning backend itself (the driver configures a read-only
        // capability set; `write` is the primary probed mutation).
        reg.insert(Scenario {
            name: "readonly-connection-rejects-mutations",
            vtable_slots: &[],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[],
            failure_contract: FailureContract::Errors {
                method: "write",
                code: ErrorCode::Unsupported,
            },
            report_tags: &["capability-skip", "read-only"],
        });
        // A competing-consumer backend self-coalesces overlapping subscriptions
        // onto one recursive, metadata-inclusive physical watch and projects
        // narrower logical subscriptions. That is sound only when enabling
        // either option adds events without replacing events from the narrower
        // stream.
        reg.insert(Scenario {
            name: "watch-directory-option-superset",
            vtable_slots: &["watch_directory"],
            required_profile: Profile::Minimal,
            required_capabilities: &["supports_watch_directory"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "watch_directory",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "watch_directory",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "watch_directory",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["watch_directory", "option-superset"],
        });
        // Cross-prefix non-split (the load-bearing reason coalescing is a
        // backend responsibility): concurrent watches on DIFFERENT prefixes
        // of ONE connection each receive all of their matching events and
        // lose none. Three watchers on one connection — W1 `root/a/` and
        // W2 `root/b/` (disjoint), plus W3 `root/` recursive (overlaps both;
        // a non-recursive `root/` watch would not match `root/a/`/`root/b/`
        // descendants). A competing-consumer transport (SQS/Pub-Sub) that
        // opens one physical consumer per `watch_directory` call
        // cannibalizes here: the single delivered batch reaches exactly one
        // consumer, starving the others. Backends that share a notification
        // resource MUST self-coalesce; this scenario is the conformance gate
        // for that, and each adopted backend must DRIVE it (a skipped result
        // does not satisfy the gate).
        reg.insert(Scenario {
            name: "watch-concurrent-cross-prefix-no-split",
            vtable_slots: &["watch_directory"],
            required_profile: Profile::Minimal,
            required_capabilities: &["supports_watch_directory"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "watch_directory",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "watch_directory",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "watch_directory",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["watch_directory", "cross-prefix", "no-split"],
        });
        // Stable scenario id: the Layer gates on its advertised
        // capabilities; the recorder proves the rejected operation never
        // crosses into its implementation.
        reg.insert(Scenario {
            name: "compat-gates-v1-capability",
            vtable_slots: &["delete"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &["library"],
            expected_calls: &[],
            failure_contract: FailureContract::Errors {
                method: "delete",
                code: ErrorCode::Unsupported,
            },
            report_tags: &["capability-skip", "stable-id"],
        });
        // Protocol-slot contract: mutations commit at
        // `continue_write -> Done`, not at `write_redirect`.
        reg.insert(Scenario {
            name: "write-redirect-commits-on-done",
            vtable_slots: &["write_redirect", "continue_write"],
            required_profile: Profile::Redirects,
            required_capabilities: &["supports_write_redirect"],
            required_config: &["test_redirect_url"],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write_redirect",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "continue_write",
                    allow_extra: true,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["write", "protocol-slot"],
        });
        // Protocol-slot contract: nothing is observable at the address while
        // a write is mid-flight. A `continue_write` that returns `Redirects`
        // has more transfers to run, and the object must not be visible until
        // the step that returns `Done`. Hosts rely on this: a caching host
        // leaves its index untouched on a redirect step precisely because the
        // address is unchanged, so anything a host derived from it is still
        // valid; a plugin that published partial content there would silently
        // invalidate those derivations. The in-tree byte cache is additionally
        // robust to a violation -- it invalidates before `continue_write` runs
        // -- but that is defence in depth, not permission.
        //
        // SCOPE: like every entry here, this pins the call sequence. The
        // registry verifies recorded calls; it cannot stat an address between
        // two of them, so the visibility assertion itself lives in the driver
        // (`ovstorage/tests/conformance_protocol_slots.rs`), which stats
        // mid-flight and requires NotFound. A provider wired only against this
        // entry gets the sequence checked and the invariant not.
        reg.insert(Scenario {
            name: "write-redirect-nothing-observable-mid-flight",
            vtable_slots: &["write_redirect", "continue_write"],
            required_profile: Profile::Redirects,
            required_capabilities: &["supports_write_redirect"],
            required_config: &["test_redirect_url"],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write_redirect",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "continue_write",
                    allow_extra: true,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["write", "protocol-slot"],
        });
        // Protocol-slot contract: a retry wrapper must never replay
        // `continue_write` — the failure surfaces and the slot is invoked
        // exactly once.
        reg.insert(Scenario {
            name: "retry-never-replays-continue-write",
            vtable_slots: &["write_redirect", "continue_write"],
            required_profile: Profile::Redirects,
            required_capabilities: &["supports_write_redirect"],
            required_config: &["test_redirect_url"],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write_redirect",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "continue_write",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "continue_write",
                code: ErrorCode::Transient,
            },
            report_tags: &["retry", "protocol-slot"],
        });
        // Protocol-slot contract: wrappers that don't understand the
        // write-plan protocol forward `write_redirect` untouched (rests on
        // the mechanically safe `inner_layer()` delegation).
        reg.insert(Scenario {
            name: "protocol-slots-pass-through",
            vtable_slots: &["write_redirect"],
            required_profile: Profile::Redirects,
            required_capabilities: &["supports_write_redirect"],
            required_config: &["test_redirect_url"],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "write_redirect",
                allow_extra: false,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["wrapper", "protocol-slot"],
        });
        reg.insert(Scenario {
            name: "materialize-unsupported-without-cache",
            vtable_slots: &["materialize"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[],
            failure_contract: FailureContract::Errors {
                method: "materialize",
                code: ErrorCode::Unsupported,
            },
            report_tags: &["materialize", "host-wrapper"],
        });
        // A stale `IfDestExists::MatchEtag` against an existing object is
        // refused with `PreconditionFailed` before any byte commits: the
        // first write seeds the target, the second names an etag the target
        // does not have. Gated on the one bit the precondition needs,
        // `supports_if_match_write`, and not on the `ConditionalWrites`
        // profile, whose `supports_no_overwrite_write` half this scenario
        // never exercises.
        //
        // LIMITATION: the registry pins the op shape and the code. Each
        // DRIVER asserts the two halves it cannot express: the refusal
        // carries `ErrorContext::Identity { new_etag }` (`None` where the
        // backend cannot observe the etag), and nothing was committed (the
        // seeded bytes and etag survive, or no committing request left).
        reg.insert(Scenario {
            name: "write-if-match-stale",
            vtable_slots: &["write"],
            required_profile: Profile::Minimal,
            required_capabilities: &["supports_if_match_write"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Errors {
                method: "write",
                code: ErrorCode::PreconditionFailed,
            },
            report_tags: &["write", "preconditions"],
        });
        // Deleting a target that does not exist answers `Ok(())`, never
        // `NotFound`: "after `Ok` the addressed object is absent" already
        // holds. The scenario has two legs against one missing target.
        //
        // The unguarded leg (`DeleteOptions::default()`) is driven by every
        // backend with a delete slot. The guarded leg (`if_match` set) also
        // answers `Ok(())`, the precondition holding vacuously, and is driven
        // where the connection advertises `supports_if_match_delete`. A
        // connection without the bit refuses any `if_match` with a typed
        // `Unsupported` before looking at the target, so its driver runs the
        // unguarded leg alone. The bit is deliberately absent from
        // `required_capabilities`: listing it would skip the unguarded leg on
        // backends that can prove it. `allow_extra` admits both the one- and
        // the two-delete shape.
        reg.insert(Scenario {
            name: "delete-missing-is-ok",
            vtable_slots: &["delete"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[ExpectedCall {
                method: "delete",
                allow_extra: true,
            }],
            failure_contract: FailureContract::Success,
            report_tags: &["delete", "idempotent"],
        });
        // A provider that sets `wants_list_backed_stat` drives this with one
        // listed `File` entry and a direct stat of the same object, checked by
        // [`crate::list_entry_fields_findings`]: `list_entry_fields` names
        // exactly the fields the entry carries as `stat` reports them.
        reg.insert(Scenario {
            name: "list-entry-fields-match-listing",
            vtable_slots: &["list_stream", "stat"],
            required_profile: Profile::Minimal,
            required_capabilities: &["supports_list", "wants_list_backed_stat"],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "list",
                    allow_extra: true,
                },
                ExpectedCall {
                    method: "stat",
                    allow_extra: true,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["list", "stat", "metadata-cache"],
        });
        reg
    }

    /// Register `scenario`.
    ///
    /// Panics on a duplicate name. The registry is a map, so a second insert
    /// under an existing name silently replaces it — a copy-pasted block with
    /// an unedited name is dead weight, and one with a *wrongly* edited name
    /// quietly removes the scenario it collides with. `with_defaults` runs in
    /// every conformance test, so this surfaces at first use.
    pub fn insert(&mut self, scenario: Scenario) {
        assert!(
            !self.by_name.contains_key(scenario.name),
            "conformance scenario `{}` is registered twice",
            scenario.name
        );
        self.by_name.insert(scenario.name, scenario);
    }

    pub fn get(&self, name: &str) -> Option<&Scenario> {
        self.by_name.get(name)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Scenario> {
        self.by_name.values()
    }

    pub fn len(&self) -> usize {
        self.by_name.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_name.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_with_defaults_seeds_named_scenarios() {
        let reg = ScenarioRegistry::with_defaults();
        assert!(!reg.is_empty());
        assert!(reg.get("stat-basic-objectinfo").is_some());
        assert!(reg.get("write-done-inline").is_some());
        assert!(reg.get("delete-existing-object").is_some());
        let stale_read = reg
            .get("read-if-match-stale")
            .expect("stale read precondition scenario is registered");
        assert_eq!(
            stale_read.failure_contract,
            FailureContract::Errors {
                method: "read",
                code: ErrorCode::PreconditionFailed,
            }
        );
        let list_stream = reg
            .get("list-stream-parity-and-cancel")
            .expect("streaming list scenario is registered");
        assert_eq!(list_stream.vtable_slots, &["list_stream"]);
        assert_eq!(list_stream.required_capabilities, &["supports_list"]);
    }

    /// The stale write guard is gated on the one bit it exercises, so a
    /// backend that enforces a destination etag without advertising
    /// no-overwrite writes is not skipped by a profile it has no use for.
    #[test]
    fn write_if_match_stale_requires_only_the_if_match_write_bit() {
        let reg = ScenarioRegistry::with_defaults();
        let stale_write = reg
            .get("write-if-match-stale")
            .expect("stale write precondition scenario is registered");
        assert_eq!(stale_write.vtable_slots, &["write"]);
        assert_eq!(stale_write.required_profile, Profile::Minimal);
        assert_eq!(
            stale_write.required_capabilities,
            &["supports_if_match_write"]
        );
        assert!(
            !stale_write
                .required_profile
                .capabilities()
                .supports_no_overwrite_write
        );
        assert_eq!(
            stale_write.expected_calls,
            &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
            ]
        );
        assert_eq!(
            stale_write.failure_contract,
            FailureContract::Errors {
                method: "write",
                code: ErrorCode::PreconditionFailed,
            }
        );
        assert_eq!(stale_write.report_tags, &["write", "preconditions"]);
    }

    /// The idempotent delete needs a delete slot and nothing else: the
    /// guarded leg's bit stays out of the gate so the unguarded leg is driven
    /// on a connection that cannot evaluate `if_match`, and the call shape
    /// admits one delete or two.
    #[test]
    fn delete_missing_is_ok_gates_on_the_delete_slot_alone() {
        let reg = ScenarioRegistry::with_defaults();
        let missing_delete = reg
            .get("delete-missing-is-ok")
            .expect("missing-target delete scenario is registered");
        assert_eq!(missing_delete.vtable_slots, &["delete"]);
        assert_eq!(missing_delete.required_profile, Profile::Minimal);
        assert!(missing_delete.required_capabilities.is_empty());
        assert_eq!(
            missing_delete.expected_calls,
            &[ExpectedCall {
                method: "delete",
                allow_extra: true,
            }]
        );
        assert_eq!(missing_delete.failure_contract, FailureContract::Success);
        assert_eq!(missing_delete.report_tags, &["delete", "idempotent"]);
    }

    /// Scenario names are append-only: a published name is never renamed or
    /// dropped, and a new one joins the end of this list. The registry holds
    /// exactly these plus the `capability-gate-*` family.
    #[test]
    fn registry_with_defaults_holds_exactly_the_published_names() {
        const PUBLISHED: &[&str] = &[
            "stat-basic-objectinfo",
            "stat-not-found",
            "read-streamed-empty",
            "read-if-match-stale",
            "write-done-inline",
            "write-creates-missing-ancestors",
            "write-no-overwrite-existing",
            "delete-existing-object",
            "copy-to-self-preserves-content",
            "rename-no-overwrite-existing",
            "list-one-level-vs-recursive",
            "list-stream-parity-and-cancel",
            "metadata-unsupported-not-called",
            "delete-on-directory-type-mismatch",
            "delete-directory-on-file-type-mismatch",
            "list-on-file-type-mismatch",
            "read-on-directory-type-mismatch",
            "readonly-connection-rejects-mutations",
            "watch-directory-option-superset",
            "watch-concurrent-cross-prefix-no-split",
            "compat-gates-v1-capability",
            "write-redirect-commits-on-done",
            "write-redirect-nothing-observable-mid-flight",
            "retry-never-replays-continue-write",
            "protocol-slots-pass-through",
            "materialize-unsupported-without-cache",
            "write-if-match-stale",
            "delete-missing-is-ok",
            "pinned-read",
            "byte-cache-outcome",
            "strong-etag-content",
            "list-entry-fields-match-listing",
        ];
        let reg = ScenarioRegistry::with_defaults();
        let mut expected: Vec<&str> = PUBLISHED
            .iter()
            .copied()
            .chain(CAPABILITY_GATE_SCENARIOS.iter().map(|&(name, _)| name))
            .collect();
        expected.sort_unstable();
        let registered: Vec<&str> = reg.iter().map(|scenario| scenario.name).collect();
        assert_eq!(registered, expected);
        assert_eq!(reg.len(), PUBLISHED.len() + CAPABILITY_GATE_SCENARIOS.len());
    }

    #[test]
    fn copy_rename_contracts_require_availability_not_mechanism() {
        let reg = ScenarioRegistry::with_defaults();
        let copy = reg.get("copy-to-self-preserves-content").unwrap();
        assert_eq!(copy.required_capabilities, &["supports_copy"]);
        let rename = reg.get("rename-no-overwrite-existing").unwrap();
        assert_eq!(
            rename.required_capabilities,
            &["supports_rename", "supports_no_overwrite_write"],
        );
        assert_eq!(rename.required_profile, Profile::ConditionalWrites);
        for scenario in [copy, rename] {
            assert!(
                !scenario
                    .required_profile
                    .capabilities()
                    .supports_atomic_rename
            );
            assert!(
                scenario
                    .required_capabilities
                    .iter()
                    .all(|bit| !bit.contains("server_side"))
            );
        }
    }

    #[test]
    fn registry_new_starts_empty() {
        let reg = ScenarioRegistry::new();
        assert!(reg.is_empty());
    }

    #[test]
    fn profile_minimal_advertises_floor_capabilities() {
        let caps = Profile::Minimal.capabilities();
        assert!(caps.supports_list);
        assert!(!caps.supports_native_metadata_patch);
    }

    #[test]
    fn profile_atomic_rename_advertises_atomic_bits() {
        let caps = Profile::AtomicRename.capabilities();
        assert!(caps.supports_server_side_rename);
        assert!(caps.supports_atomic_rename);
    }

    #[test]
    fn registry_insert_and_lookup() {
        let mut reg = ScenarioRegistry::new();
        reg.insert(Scenario {
            name: "round_trip",
            vtable_slots: &["write", "read", "stat"],
            required_profile: Profile::Minimal,
            required_capabilities: &[],
            required_config: &[],
            allowed_hosts: &[],
            expected_calls: &[
                ExpectedCall {
                    method: "write",
                    allow_extra: false,
                },
                ExpectedCall {
                    method: "read",
                    allow_extra: false,
                },
            ],
            failure_contract: FailureContract::Success,
            report_tags: &["smoke"],
        });
        assert_eq!(reg.len(), 1);
        let s = reg.get("round_trip").expect("inserted");
        assert_eq!(s.required_profile, Profile::Minimal);
    }
}
