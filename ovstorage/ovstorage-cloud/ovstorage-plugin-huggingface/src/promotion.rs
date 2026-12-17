// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The plugin's half of the shared promotion bookkeeping: the task-local
//! acceptance sink one `write` installs around itself, so that only the
//! Hub's answers to that operation's own requests can vindicate the
//! connection's credential, and the connection-wide refusal epoch the
//! transport bumps when the Hub rejects the bearer.

use std::sync::Arc;

use ovstorage_plugin::connection::promotion::{self, EvidenceScope};

pub(crate) use ovstorage_plugin::connection::promotion::OperationEvidence;

pub(crate) use ovstorage_plugin::connection::promotion::RefusalEpoch;

tokio::task_local! {
    /// The sink of the operation running on this task, when one is.
    static OPERATION_EVIDENCE: Arc<OperationEvidence>;
}

/// This plugin's slot in the shared scheme; one per plugin so a request one
/// plugin sends inside another's operation never credits the wrong sink.
pub(crate) struct HfEvidence;

impl EvidenceScope for HfEvidence {
    fn sink() -> &'static tokio::task::LocalKey<Arc<OperationEvidence>> {
        &OPERATION_EVIDENCE
    }
}

/// Run `future` with `evidence` installed as the current operation's sink.
pub(crate) async fn with_operation_evidence<T>(
    evidence: Arc<OperationEvidence>,
    future: impl std::future::Future<Output = T>,
) -> T {
    promotion::with_operation_evidence::<HfEvidence, _>(evidence, future).await
}

/// Credit an acceptance to the operation running on this task, if any.
pub(crate) fn credit_acceptance() {
    promotion::credit_operation_acceptance::<HfEvidence>();
}

/// Whether `status` answered a bearer-carrying request only an
/// authenticated, routed request could earn: the shared allowlist (`2xx`,
/// `409`, `412`, `416`). A `404` is excluded on purpose: the Hub answers it
/// for a repository the token may not see as well as for a missing path.
pub(crate) fn proves_credential(status: u16) -> bool {
    promotion::status_is_routed_verdict(status)
}

/// Record what the Hub said to a request in the shared promotion
/// bookkeeping. Only a request the plugin attached its bearer to is judged:
/// a `401` bumps the connection-wide refusal epoch, so every operation in
/// flight sees the bearer refused, and an answer only an authenticated,
/// routed request can earn is credited to the operation running on this
/// task, and to nobody when none is. An edge answer such as a `429` or a
/// `5xx`, or a `404` the Hub also gives for a repository the token may not
/// see, counts for nothing either way. This is the one place the plugin
/// judges a response for promotion.
pub(crate) fn note_answer(refusals: &RefusalEpoch, bearer_attached: bool, status: u16) {
    if !bearer_attached {
        return;
    }
    if status == 401 {
        refusals.bump();
    } else if proves_credential(status) {
        credit_acceptance();
    }
}
