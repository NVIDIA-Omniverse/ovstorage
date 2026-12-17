// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! SPI precondition helpers.
//!
//! The SPI's `if_match` on read/delete/update_metadata is an opaque
//! etag string (`Option<String>`).
//!
//! Nucleus's enforceable wire conditional on the one mutating op that
//! carries one (`update_asset`) is an etag — IDL: `update_asset(path,
//! etag?, ...)`. Read-side address selection uses the `?branch&checkpoint`
//! URL *query*, which is part of the resolved address, not `if_match`. It is
//! the query and not the fragment that carries this: canonicalization drops a
//! fragment, and normalizes query escapes without discarding the pin.
//!
//! A read pin has no wire conditional: `read_asset_version`'s `etag` argument
//! is a history cursor, not a precondition. The plugin checks a read's
//! `if_match` itself, against the etag of the answer it returns
//! ([`check_read_pin`]).
//!
//! `delete` / `copy` / `rename` on Nucleus refuse `if_match` entirely
//! because their omni1 IDLs (`delete2`, `copy2`, `rename2`) carry no
//! per-path etag field; those refusals live on the SPI entry points
//! themselves, not in this helper. [`require_etag_only_if_match`] is
//! retained as a no-op call site so call paths read uniformly with the
//! other plugins (see `ovstorage-plugin-s3/src/convert.rs`).

use ovstorage_plugin::{Error, ErrorCode, ErrorContext, Result};

/// No-op: the SPI's `if_match` is already an opaque etag string. Kept
/// as a call site so call paths read uniformly across plugins.
#[inline]
pub fn require_etag_only_if_match<S: AsRef<str> + ?Sized>(_if_match: Option<&S>) -> Result<()> {
    Ok(())
}

/// Refuse a read whose pin does not name `etag`, the etag of the answer the
/// read returns, before any byte or redirect is handed out.
///
/// The comparison is exact string equality, as the redirect follower's check
/// of a declared strong etag is. A refusal is `PreconditionFailed` carrying
/// the observed etag in [`ErrorContext::Identity`]. A pin is enforced only
/// where the answer reports an etag: an answer without one (an entry under a
/// mount) offers nothing to compare, so the read is served, the rule the http
/// plugin and the redirect follower apply to a response without an `ETag`.
pub fn check_read_pin(pin: Option<&str>, etag: Option<&str>) -> Result<()> {
    let (Some(pin), Some(etag)) = (pin, etag) else {
        return Ok(());
    };
    if etag == pin {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::PreconditionFailed,
        "Nucleus read: the asset's etag does not match the read pin",
    )
    .with_context(ErrorContext::Identity {
        new_etag: Some(etag.to_owned()),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_none() {
        require_etag_only_if_match::<str>(None).expect("None is no precondition");
    }

    #[test]
    fn accepts_etag_only() {
        require_etag_only_if_match(Some("v1")).expect("etag-only is supported");
    }

    #[test]
    fn an_unpinned_read_needs_no_etag() {
        check_read_pin(None, Some("7")).expect("no pin, nothing to check");
        check_read_pin(None, None).expect("no pin, nothing to check");
    }

    #[test]
    fn a_pin_naming_the_etag_is_satisfied() {
        check_read_pin(Some("7"), Some("7")).expect("the pin names the asset's etag");
    }

    #[test]
    fn a_pin_naming_another_etag_is_refused_with_the_observed_etag() {
        let error = check_read_pin(Some("6"), Some("7")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("7".into())
            })
        );
    }

    /// An answer without an etag offers nothing to compare a pin with, so the
    /// read is served, as the http plugin serves a GET that carries no `ETag`.
    #[test]
    fn a_pin_on_an_answer_without_an_etag_is_served() {
        check_read_pin(Some("7"), None).expect("an answer without an etag is served");
    }
}
