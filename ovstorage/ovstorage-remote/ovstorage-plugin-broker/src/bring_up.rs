// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Why a broker connection that publishes no roots is parked.
//!
//! A connection whose bring-up fails parks in the shared `ConnectionSet`, which
//! records the failed attempt's typed [`Error`] on the connection's auth state;
//! a failed grant parks awaiting sign-in without one, and the connection's
//! [`FailureReport`] keeps that failure. The broker publishes roots only to a
//! connection that came up, so a parked connection routes nothing and every
//! call answers `NoRoute`. The layer turns the failure into a [`parked_clause`]
//! for that `NoRoute`, so a caller can tell a refused credential from an
//! untrusted certificate without running `doctor`.
//!
//! The clause names only the error code and a fixed phrase per
//! [`BringUpFailure`]. The error's message never reaches it: the message names
//! the discovery URL, the identity provider or the broker endpoint, and before
//! root discovery an address cannot identify the connection that owns it, so a
//! `NoRoute` for one caller's address must not describe another connection's
//! deployment.
//!
//! The kind of failure is a property of the bring-up stage that failed and of
//! the transport cause, neither of which the error code carries: an untrusted
//! certificate and an unreachable identity provider are both `Transient`. The
//! failing stage marks its error with a fixed `next_action` (a recovery hint the
//! caller also receives) and [`BringUpFailure::of`] reads the mark back, so the
//! producer and the reader share one constant per kind.

use ovstorage_plugin::{AuthReason, ConnectionAuthState, Error, ErrorCode};

/// The `next_action` an error carries when a server's TLS certificate was not
/// accepted on the way to the broker.
pub(crate) const NEXT_ACTION_TRUST_CERTIFICATE: &str = "trust-server-certificate";
/// The `next_action` of a failure to reach the broker's discovery address.
pub(crate) const NEXT_ACTION_CHECK_DISCOVERY: &str = "check-broker-discovery-address";
/// The `next_action` of a services document the client cannot use.
pub(crate) const NEXT_ACTION_CHECK_SERVICES_DOCUMENT: &str = "check-broker-services-document";
/// The `next_action` of a failure to reach or use the identity provider.
pub(crate) const NEXT_ACTION_CHECK_IDENTITY_PROVIDER: &str = "check-identity-provider";
/// The `next_action` of a broker endpoint that did not answer.
pub(crate) const NEXT_ACTION_CHECK_BROKER_ENDPOINT: &str = "check-broker-endpoint";

/// The bring-up stage an error came from, for the stages that do not already
/// tell the failure apart by code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Stage {
    /// The broker's discovery address: its auth-config or services document.
    Discovery,
    /// The identity provider: its OpenID configuration or token endpoint.
    IdentityProvider,
    /// The broker's gRPC endpoint.
    BrokerEndpoint,
}

impl Stage {
    fn next_action(self) -> &'static str {
        match self {
            Stage::Discovery => NEXT_ACTION_CHECK_DISCOVERY,
            Stage::IdentityProvider => NEXT_ACTION_CHECK_IDENTITY_PROVIDER,
            Stage::BrokerEndpoint => NEXT_ACTION_CHECK_BROKER_ENDPOINT,
        }
    }
}

/// Mark `error` as coming from `stage`. An error that is already marked keeps
/// its mark (the most specific cause, such as an untrusted certificate, is set
/// where the transport error is still typed), and an error whose code already
/// names the failure (a refused or unavailable credential, a denied
/// permission) is left as it is.
pub(crate) fn at_stage(error: Error, stage: Stage) -> Error {
    if error.next_action().is_some()
        || error.code() == ErrorCode::Cancelled
        || code_names_the_failure(error.code())
    {
        return error;
    }
    // A services document the client cannot use is `NotConfigured`; every
    // other discovery failure is a failure to reach the address.
    if stage == Stage::Discovery && error.code() == ErrorCode::NotConfigured {
        return error.with_next_action(NEXT_ACTION_CHECK_SERVICES_DOCUMENT);
    }
    error.with_next_action(stage.next_action())
}

/// Mark a transport error whose cause is a TLS certificate this process does
/// not accept; any other error is returned as it is.
pub(crate) fn mark_certificate(error: Error, cause: &(dyn std::error::Error + 'static)) -> Error {
    if is_untrusted_certificate(cause) {
        error.with_next_action(NEXT_ACTION_TRUST_CERTIFICATE)
    } else {
        error
    }
}

/// Whether `error`'s cause chain holds a rustls certificate rejection. An
/// `io::Error` hides the error it wraps from `source()`, so the walk also
/// looks inside it.
pub(crate) fn is_untrusted_certificate(error: &(dyn std::error::Error + 'static)) -> bool {
    let mut cause = Some(error);
    while let Some(current) = cause {
        if let Some(tls) = current.downcast_ref::<rustls::Error>() {
            return matches!(tls, rustls::Error::InvalidCertificate(_));
        }
        if let Some(inner) = current
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            && is_untrusted_certificate(inner)
        {
            return true;
        }
        cause = current.source();
    }
    false
}

fn code_names_the_failure(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::AuthRequired
            | ErrorCode::AuthExpired
            | ErrorCode::AuthCancelled
            | ErrorCode::CredentialExpired
            | ErrorCode::CredentialUnavailable
            | ErrorCode::PermissionDenied
    )
}

/// Why a bring-up attempt failed, as far as a fixed phrase may say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BringUpFailure {
    UntrustedCertificate,
    DiscoveryUnreachable,
    ServicesDocument,
    IdentityProviderUnreachable,
    BrokerEndpointUnreachable,
    CredentialRefused,
    CredentialUnavailable,
    PermissionDenied,
    Unclassified,
}

impl BringUpFailure {
    /// Classify a recorded bring-up error by its code and its stage mark.
    pub(crate) fn of(error: &Error) -> Self {
        match error.code() {
            ErrorCode::PermissionDenied => return Self::PermissionDenied,
            ErrorCode::CredentialUnavailable => return Self::CredentialUnavailable,
            ErrorCode::AuthRequired
            | ErrorCode::AuthExpired
            | ErrorCode::AuthCancelled
            | ErrorCode::CredentialExpired => return Self::CredentialRefused,
            _ => {}
        }
        match error.next_action() {
            Some(NEXT_ACTION_TRUST_CERTIFICATE) => Self::UntrustedCertificate,
            Some(NEXT_ACTION_CHECK_DISCOVERY) => Self::DiscoveryUnreachable,
            Some(NEXT_ACTION_CHECK_SERVICES_DOCUMENT) => Self::ServicesDocument,
            Some(NEXT_ACTION_CHECK_IDENTITY_PROVIDER) => Self::IdentityProviderUnreachable,
            Some(NEXT_ACTION_CHECK_BROKER_ENDPOINT) => Self::BrokerEndpointUnreachable,
            _ => Self::Unclassified,
        }
    }

    /// The fixed phrase for this kind. It names no host, URL or account.
    pub(crate) fn phrase(self) -> &'static str {
        match self {
            Self::UntrustedCertificate => "a server's TLS certificate was not trusted",
            Self::DiscoveryUnreachable => "the broker discovery address could not be reached",
            Self::ServicesDocument => "the broker services document could not be used",
            Self::IdentityProviderUnreachable => {
                "the identity provider could not be reached or used"
            }
            Self::BrokerEndpointUnreachable => "the broker endpoint could not be reached",
            Self::CredentialRefused => "the credential was refused",
            Self::CredentialUnavailable => "the credential could not be read",
            Self::PermissionDenied => "permission was denied",
            Self::Unclassified => "bring-up failed",
        }
    }
}

/// The error the connection's last bring-up attempt recorded, if any.
fn recorded_error(state: &ConnectionAuthState) -> Option<&Error> {
    match state {
        ConnectionAuthState::AwaitingAuth { last_attempt, .. } => last_attempt
            .as_ref()
            .and_then(|attempt| attempt.error.as_ref()),
        ConnectionAuthState::AuthFailed { error, .. } => Some(error),
        ConnectionAuthState::Authenticated { .. } | ConnectionAuthState::Anonymous => None,
    }
}

/// The `NoRoute` clause for a connection that publishes no roots, from the
/// auth state the `ConnectionSet` recorded for it and the connection's
/// [`FailureReport`]. A recorded error gives its code and the fixed phrase for
/// its kind. A connection parked awaiting sign-in without a recorded error
/// gives the failure its last bring-up attempt reported, if that attempt
/// failed, and otherwise the fixed label of its reason. `None` for a
/// connection that is not parked.
pub(crate) fn parked_clause(state: &ConnectionAuthState, report: &FailureReport) -> Option<String> {
    let parked = |failure: BringUpFailure, code: ErrorCode| {
        Some(format!(
            "a connection with no roots is parked: {} ({})",
            failure.phrase(),
            code.as_str()
        ))
    };
    if let Some(error) = recorded_error(state) {
        return parked(BringUpFailure::of(error), error.code());
    }
    if matches!(state, ConnectionAuthState::AwaitingAuth { .. })
        && let Some((failure, code)) = report.current()
    {
        return parked(failure, code);
    }
    match state {
        ConnectionAuthState::AwaitingAuth { reason, .. } => Some(format!(
            "a connection with no roots is awaiting authentication ({})",
            auth_reason_label(reason)
        )),
        _ => None,
    }
}

fn auth_reason_label(reason: &AuthReason) -> &'static str {
    match reason {
        AuthReason::NeverAuthenticated => "never authenticated",
        AuthReason::RefreshTokenExpired => "refresh token expired",
        AuthReason::RefreshTokenRevoked => "refresh token revoked",
        AuthReason::CredentialsRotated => "credentials rotated",
        AuthReason::ManuallyRequested => "manually requested",
        AuthReason::BackendUnreachable => "backend unreachable",
        AuthReason::Unknown { .. } => "unknown",
    }
}

/// The bring-up failures of one connection, shared by its driver and the
/// layer's instance.
///
/// A failure the driver turns into a park awaiting sign-in (a refused grant or
/// a failed refresh of a supplied token) reaches the `ConnectionSet` without an
/// error, because such a park does not count toward `AuthFailed`; the report
/// keeps its kind and code for the `NoRoute` clause. The report also logs each
/// failure at warn once per change of reason rather than on every attempt.
#[derive(Default)]
pub(crate) struct FailureReport {
    /// The failure of the connection's latest bring-up attempt, if it failed.
    current: parking_lot::Mutex<Option<(BringUpFailure, ErrorCode)>>,
    /// The failure last logged.
    logged: parking_lot::Mutex<Option<(BringUpFailure, ErrorCode)>>,
    /// Whether the attempt in progress has reported a failure.
    attempt_failed: std::sync::atomic::AtomicBool,
}

impl FailureReport {
    /// A bring-up attempt starts. The previous attempt's failure stays until
    /// this attempt completes, so a cancelled or dropped attempt, which leaves
    /// the connection's state as it was, leaves its diagnostic too.
    pub(crate) fn begin(&self) {
        self.attempt_failed
            .store(false, std::sync::atomic::Ordering::SeqCst);
    }

    /// The attempt in progress completed without coming up and without an
    /// error of its own (it needs an interactive sign-in): unless it reported
    /// a failure on the way, the previous failure no longer describes the
    /// connection.
    pub(crate) fn finished(&self) {
        if !self
            .attempt_failed
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            *self.current.lock() = None;
        }
    }

    /// The failure of the latest bring-up attempt, if it failed.
    pub(crate) fn current(&self) -> Option<(BringUpFailure, ErrorCode)> {
        *self.current.lock()
    }

    /// Record `error` as the latest attempt's failure, and log it at warn
    /// when its kind or code differs from the failure last logged.
    pub(crate) fn failed(&self, error: &Error) {
        if error.code() == ErrorCode::Cancelled {
            return;
        }
        let failure = (BringUpFailure::of(error), error.code());
        *self.current.lock() = Some(failure);
        self.attempt_failed
            .store(true, std::sync::atomic::Ordering::SeqCst);
        let mut logged = self.logged.lock();
        if logged.as_ref() == Some(&failure) {
            return;
        }
        *logged = Some(failure);
        drop(logged);
        tracing::warn!(
            target: "ovstorage.broker.auth",
            code = error.code().as_str(),
            reason = failure.0.phrase(),
            error = %error.message(),
            "broker: connection bring-up failed; the connection publishes no roots until it comes up"
        );
    }

    /// Forget both failures: the connection came up, so the next failure is a
    /// change of state and is logged.
    pub(crate) fn succeeded(&self) {
        *self.current.lock() = None;
        *self.logged.lock() = None;
    }
}

#[cfg(test)]
mod tests {
    use std::time::SystemTime;

    use ovstorage_plugin::AuthAttempt;

    use super::*;

    const PRIVATE: &str =
        "private-detail at https://internal.broker.example/api/v2/services for alice@example.com";

    fn awaiting(error: Error) -> ConnectionAuthState {
        ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::BackendUnreachable,
            last_attempt: Some(AuthAttempt {
                at: SystemTime::now(),
                error: Some(error),
            }),
        }
    }

    /// Every kind's clause carries its code and fixed phrase, and none of the
    /// error message or the `Unknown` reason details.
    #[test]
    fn the_clause_omits_private_error_and_reason_details() {
        let cases = [
            (
                Error::new(ErrorCode::Transient, PRIVATE)
                    .with_next_action(NEXT_ACTION_TRUST_CERTIFICATE),
                "a server's TLS certificate was not trusted (Transient)",
            ),
            (
                at_stage(Error::new(ErrorCode::Transient, PRIVATE), Stage::Discovery),
                "the broker discovery address could not be reached (Transient)",
            ),
            (
                at_stage(
                    Error::new(ErrorCode::NotConfigured, PRIVATE),
                    Stage::Discovery,
                ),
                "the broker services document could not be used (NotConfigured)",
            ),
            (
                at_stage(
                    Error::new(ErrorCode::Transient, PRIVATE),
                    Stage::IdentityProvider,
                ),
                "the identity provider could not be reached or used (Transient)",
            ),
            (
                at_stage(
                    Error::new(ErrorCode::BrokerUnavailable, PRIVATE),
                    Stage::BrokerEndpoint,
                ),
                "the broker endpoint could not be reached (BrokerUnavailable)",
            ),
            (
                at_stage(
                    Error::new(ErrorCode::AuthRequired, PRIVATE),
                    Stage::BrokerEndpoint,
                ),
                "the credential was refused (AuthRequired)",
            ),
            (
                Error::new(ErrorCode::CredentialUnavailable, PRIVATE),
                "the credential could not be read (CredentialUnavailable)",
            ),
            (
                Error::new(ErrorCode::PermissionDenied, PRIVATE),
                "permission was denied (PermissionDenied)",
            ),
            (
                Error::new(ErrorCode::Internal, PRIVATE),
                "bring-up failed (Internal)",
            ),
        ];
        for (error, expected) in cases {
            let clause =
                parked_clause(&awaiting(error.clone()), &FailureReport::default()).unwrap();
            assert_eq!(
                clause,
                format!("a connection with no roots is parked: {expected}")
            );
            let failed = ConnectionAuthState::AuthFailed { error, attempts: 9 };
            assert_eq!(
                parked_clause(&failed, &FailureReport::default()).unwrap(),
                clause
            );
        }
        let unknown = ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::Unknown {
                details: "private-auth-reason".into(),
            },
            last_attempt: None,
        };
        assert_eq!(
            parked_clause(&unknown, &FailureReport::default()).as_deref(),
            Some("a connection with no roots is awaiting authentication (unknown)")
        );
        assert_eq!(
            parked_clause(&ConnectionAuthState::Anonymous, &FailureReport::default()),
            None
        );
    }

    /// A park awaiting sign-in with no recorded error takes its reason from
    /// the failure report; a recorded error wins over the report, a cancelled
    /// attempt keeps it, and an attempt that completes without failing clears
    /// it.
    #[test]
    fn the_report_names_a_park_that_recorded_no_error() {
        let report = FailureReport::default();
        report.failed(&Error::new(ErrorCode::AuthExpired, PRIVATE));
        let parked = ConnectionAuthState::AwaitingAuth {
            reason: AuthReason::RefreshTokenExpired,
            last_attempt: None,
        };
        assert_eq!(
            parked_clause(&parked, &report).as_deref(),
            Some("a connection with no roots is parked: the credential was refused (AuthExpired)")
        );
        assert_eq!(
            parked_clause(
                &awaiting(Error::new(ErrorCode::PermissionDenied, PRIVATE)),
                &report
            )
            .as_deref(),
            Some("a connection with no roots is parked: permission was denied (PermissionDenied)")
        );
        report.begin();
        report.failed(&Error::new(ErrorCode::Cancelled, "cancelled"));
        assert_eq!(
            parked_clause(&parked, &report).as_deref(),
            Some("a connection with no roots is parked: the credential was refused (AuthExpired)"),
            "a cancelled attempt keeps the previous diagnostic"
        );
        report.finished();
        assert_eq!(
            parked_clause(&parked, &report).as_deref(),
            Some("a connection with no roots is awaiting authentication (refresh token expired)"),
            "an attempt that completed without a failure clears it"
        );
        report.begin();
        report.failed(&Error::new(ErrorCode::AuthExpired, PRIVATE));
        report.finished();
        assert!(
            report.current().is_some(),
            "an attempt that reported a failure keeps it"
        );
    }

    /// A credential failure keeps its own code-named kind at every stage, and
    /// an error already marked keeps the more specific mark.
    #[test]
    fn a_stage_mark_never_overrides_a_more_specific_cause() {
        let refused = at_stage(
            Error::new(ErrorCode::AuthExpired, "refused"),
            Stage::IdentityProvider,
        );
        assert_eq!(refused.next_action(), None);
        assert_eq!(
            BringUpFailure::of(&refused),
            BringUpFailure::CredentialRefused
        );
        let certificate = at_stage(
            Error::new(ErrorCode::Transient, "tls").with_next_action(NEXT_ACTION_TRUST_CERTIFICATE),
            Stage::IdentityProvider,
        );
        assert_eq!(
            BringUpFailure::of(&certificate),
            BringUpFailure::UntrustedCertificate
        );
    }

    /// The warning is logged once per change of reason, not on every attempt,
    /// and again after the connection came up.
    #[test]
    fn a_failure_is_logged_once_per_change_of_reason() {
        let logs = ovstorage_test_log::ThreadLogs::start();
        let count = || logs.events_at(tracing::Level::WARN).len();
        let report = FailureReport::default();
        let unreachable = at_stage(
            Error::new(ErrorCode::Transient, "down"),
            Stage::IdentityProvider,
        );
        report.failed(&unreachable);
        report.failed(&unreachable);
        assert_eq!(count(), 1, "a repeated failure is not logged again");
        report.failed(&Error::new(ErrorCode::AuthExpired, "refused"));
        assert_eq!(count(), 2, "a new reason is logged");
        report.failed(&Error::new(ErrorCode::Cancelled, "cancelled"));
        assert_eq!(count(), 2, "a cancelled attempt is not a failure");
        report.succeeded();
        report.failed(&Error::new(ErrorCode::AuthExpired, "refused"));
        assert_eq!(count(), 3, "a failure after success is logged");
    }

    /// A certificate rejection is found inside the `io::Error` that hides it
    /// from `source()`; another TLS error is not a certificate rejection.
    #[test]
    fn a_certificate_rejection_is_found_through_an_io_error() {
        let rejected = std::io::Error::other(rustls::Error::InvalidCertificate(
            rustls::CertificateError::UnknownIssuer,
        ));
        assert!(is_untrusted_certificate(&rejected));
        let other = std::io::Error::other(rustls::Error::HandshakeNotComplete);
        assert!(!is_untrusted_certificate(&other));
        let refused = std::io::Error::from(std::io::ErrorKind::ConnectionRefused);
        assert!(!is_untrusted_certificate(&refused));
    }
}
