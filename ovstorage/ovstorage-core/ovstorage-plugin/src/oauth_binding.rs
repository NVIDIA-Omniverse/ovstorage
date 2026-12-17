// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! In-process fencing for OAuth credential publication.
//!
//! The secret store is the source of truth for each durable credential key.
//! `persistence_id` is the only account separator: sharing one for an endpoint
//! and client is sharing an identity by operator decision. A display label is
//! not an account separator.
//!
//! An [`IdentityLease`] guards publication within this process: a superseded
//! sign-in must not write credentials over a newer sign-in. The lease does not
//! establish ownership of a durable key across connections or processes.
//!
//! The cross-process sign-out guarantee is that the credential is gone from
//! this machine. Deleting the durable record does not revoke provider tokens or
//! erase access tokens already held in another process's memory.

use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::types::{SecretBundle, SecretValue};
use crate::{Error, ErrorCode};

/// Shared durable account discriminator validation; see
/// [`ovstorage_layer::validate_persistence_id`] for the validation rule.
pub use ovstorage_layer::validate_persistence_id;

/// A short, non-reversible tag for an identity value, safe to log and stable
/// enough to compare two log lines. Empty values render as `<none>`.
pub fn fingerprint(value: &str) -> String {
    if value.is_empty() {
        return "<none>".into();
    }
    let digest = Sha256::digest(value.as_bytes());
    format!("id:{}", &URL_SAFE_NO_PAD.encode(digest)[..12])
}

/// Pull the refresh token out of the `oauth` field of a credential bundle.
///
/// `None` for a bundle with no `oauth` field, a non-OAuth field, a missing or
/// empty refresh token, or non-UTF-8 bytes — every case where the bundle names
/// no lineage to compare against.
pub fn refresh_token_of(creds: &SecretBundle) -> Option<String> {
    match creds.fields.get("oauth")? {
        SecretValue::OAuthToken { refresh, .. } => {
            let text = std::str::from_utf8(&refresh.as_ref()?.0).ok()?;
            (!text.is_empty()).then(|| text.to_string())
        }
        _ => None,
    }
}

/// The owner of a connection's identity generation.
///
/// Implemented by whatever holds the live credential state — `DiscoveryState`
/// in the OAuth plugins, `NucleusShared` in the Nucleus plugin. It exists so
/// that "is this flow still current?" is asked of the generation's owner under
/// the owner's own lock, rather than compared against a `u64` some caller read
/// earlier.
///
/// # What may run inside the fence
///
/// The closure runs while an identity lock is held, and that lock is on the
/// path of every credential install. It MUST be bounded, non-blocking, and
/// MUST NOT acquire another lock or perform I/O. Durable writes belong on the
/// publication lock instead, which exists precisely so a slow secret store call
/// never runs here — a DBus, Keychain or Windows credential-manager round trip
/// can take seconds, and the Nucleus identity fence is its session lock, which
/// the read path also takes.
pub trait IdentityEpoch: Send + Sync {
    /// Run `f` while holding the lock that makes this connection's identity
    /// generation and published credential atomic, passing their snapshot as
    /// read under that lock.
    fn with_identity_fence(&self, f: &mut dyn FnMut(EpochView<'_>) -> LeaseVerdict)
    -> LeaseVerdict;
}

/// What the identity fence exposes, read as one consistent snapshot.
#[derive(Debug, Clone, Copy)]
pub struct EpochView<'a> {
    /// The connection's identity generation.
    pub generation: u64,
    /// A [`fingerprint`] of the refresh token the live identity published.
    ///
    /// This is what lets a durable write prove the credential it carries
    /// belongs to the CURRENT generation rather than merely coexisting with it.
    /// A fingerprint compares the secret without copying it, including for
    /// providers whose tokens are opaque.
    pub published_credential: Option<&'a str>,
}

/// The outcome of work attempted under an identity fence.
#[derive(Debug, PartialEq, Eq)]
pub enum LeaseVerdict {
    /// The lease was current and the work ran.
    Current,
    /// The generation had moved, or its owner is gone: the work did not run.
    Superseded,
}

/// A capability to publish credential state on behalf of one identity epoch.
///
/// Minted when a flow begins and required by every entry point that publishes
/// credential state — a durable write, a credential adoption, a terminal auth
/// event. A flow that has been superseded cannot express the write, so
/// fencing stops being a decision each call site makes (and a new call site
/// forgets) and becomes the only way to reach the operation at all.
///
/// The epoch is held **weakly**, and that is a guard against a future shape
/// rather than a live one: today `identity_epoch()` hands out a fresh `Arc` per
/// call over an already-`Arc`'d inner state, so the state is retained
/// regardless and the upgrade never fails. It is `Weak` so that a lease held by
/// a flow which parks for minutes — an interactive sign-in waiting on a person
/// — cannot be what keeps a removed connection's credential state alive if the
/// epoch ever becomes uniquely owned. A dropped epoch reads as superseded,
/// which is the fail-closed answer: state that no longer exists cannot
/// authorize a durable write.
pub struct IdentityLease {
    epoch: std::sync::Weak<dyn IdentityEpoch>,
    anchor: LeaseAnchor,
}

/// What a lease is measured against.
///
/// Which anchor is correct depends on whether the flow holding the lease is
/// the one that changed the identity.
#[derive(Debug, Clone)]
enum LeaseAnchor {
    /// An identity generation this flow must still own.
    ///
    /// For a flow that made no identity change, that is the generation it
    /// began at. For an interactive sign-in it is the generation its OWN commit
    /// produced — anchoring such a flow where it started would refuse every
    /// sign-in, since by the time its credential is written the generation has
    /// moved by exactly one: its own.
    ///
    /// The generation distinguishes sign-ins even when the provider's tokens
    /// expose no inspectable identity.
    Generation(u64),
}

impl std::fmt::Debug for IdentityLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IdentityLease")
            .field("anchor", &self.anchor)
            .field("epoch_live", &self.epoch.upgrade().is_some())
            .finish()
    }
}

impl IdentityLease {
    /// Capture the epoch's current generation.
    pub fn capture(epoch: &Arc<dyn IdentityEpoch>) -> Self {
        let mut captured = 0;
        epoch.with_identity_fence(&mut |view| {
            captured = view.generation;
            LeaseVerdict::Current
        });
        Self {
            epoch: Arc::downgrade(epoch),
            anchor: LeaseAnchor::Generation(captured),
        }
    }

    /// A lease on a generation the caller already knows — for an interactive
    /// sign-in, the one its own commit produced.
    pub fn at_generation(epoch: &Arc<dyn IdentityEpoch>, generation: u64) -> Self {
        Self {
            epoch: Arc::downgrade(epoch),
            anchor: LeaseAnchor::Generation(generation),
        }
    }

    /// Run `f` under the identity fence, but only while this lease is current.
    ///
    /// The compare and the work are one step: an identity-changing install
    /// holds the same lock across its own generation bump, so it cannot land
    /// between them.
    pub fn if_current(&self, f: &mut dyn FnMut() -> LeaseVerdict) -> LeaseVerdict {
        let Some(epoch) = self.epoch.upgrade() else {
            return LeaseVerdict::Superseded;
        };
        epoch.with_identity_fence(&mut |view| {
            let LeaseAnchor::Generation(captured) = &self.anchor;
            let current = view.generation == *captured;
            if !current {
                return LeaseVerdict::Superseded;
            }
            f()
        })
    }

    /// Whether the flow that minted this lease still owns the identity.
    pub fn is_current(&self) -> bool {
        self.if_current(&mut || LeaseVerdict::Current) == LeaseVerdict::Current
    }

    /// The error a superseded flow reports rather than publishing.
    pub fn superseded_error(&self) -> Error {
        Error::new(
            ErrorCode::AuthCancelled,
            "this sign-in was superseded by a newer one for the same connection; \
             its credentials were not published",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn persistence_id_validation_is_available_through_all_public_paths() {
        for validate in [
            ovstorage_layer::validate_persistence_id,
            super::validate_persistence_id,
            crate::oauth_secret_store::validate_persistence_id,
        ] {
            assert_eq!(validate("alice bob").unwrap(), "alice bob");
            assert_eq!(validate("").unwrap(), "");
            assert_eq!(
                validate("alice ").unwrap_err().code(),
                ErrorCode::InvalidArgument,
            );
        }
    }

    struct TestEpoch(std::sync::Mutex<(u64, Option<String>)>);

    impl IdentityEpoch for TestEpoch {
        fn with_identity_fence(
            &self,
            f: &mut dyn FnMut(EpochView<'_>) -> LeaseVerdict,
        ) -> LeaseVerdict {
            let state = self.0.lock().unwrap();
            f(EpochView {
                generation: state.0,
                published_credential: state.1.as_deref(),
            })
        }
    }

    #[test]
    fn superseded_and_dropped_epochs_cannot_publish() {
        let state = Arc::new(TestEpoch(std::sync::Mutex::new((7, None))));
        let epoch: Arc<dyn IdentityEpoch> = state.clone();
        let old = IdentityLease::capture(&epoch);
        assert!(old.is_current());
        state.0.lock().unwrap().0 = 8;
        assert_eq!(
            old.if_current(&mut || panic!("superseded flow published")),
            LeaseVerdict::Superseded
        );
        assert_eq!(old.superseded_error().code(), ErrorCode::AuthCancelled);

        let current = IdentityLease::at_generation(&epoch, 8);
        let mut published = false;
        assert_eq!(
            current.if_current(&mut || {
                published = true;
                LeaseVerdict::Current
            }),
            LeaseVerdict::Current
        );
        assert!(published);
        drop(epoch);
        drop(state);
        assert_eq!(
            current.if_current(&mut || panic!("dropped epoch published")),
            LeaseVerdict::Superseded
        );
    }

    #[test]
    fn published_credential_guard_compares_opaque_refresh_tokens() {
        use crate::oauth_secret_store::{bundle_carries_published_credential, oauth_bundle};

        let epoch = TestEpoch(std::sync::Mutex::new((1, Some(fingerprint("current")))));
        assert!(bundle_carries_published_credential(
            &epoch,
            &oauth_bundle("access", Some("current"), None)
        ));
        assert!(!bundle_carries_published_credential(
            &epoch,
            &oauth_bundle("access", Some("superseded"), None)
        ));
        assert!(bundle_carries_published_credential(
            &epoch,
            &oauth_bundle("access", None, None)
        ));
        epoch.0.lock().unwrap().1 = None;
        assert!(bundle_carries_published_credential(
            &epoch,
            &oauth_bundle("access", Some("current"), None)
        ));
    }
}
