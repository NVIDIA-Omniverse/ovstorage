// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Shared validation for durable credential account discriminators.

use crate::{Error, ErrorCode, Result};

/// Connection configuration key for a durable account discriminator.
pub const PERSISTENCE_ID_KEY: &str = "persistence_id";

/// Validate an operator-supplied durable account discriminator.
///
/// Surrounding whitespace is **rejected, not trimmed**. Trimming would map
/// `"alice"` and `"alice "` onto one durable key, silently merging two
/// connections the operator wrote as different — which is the collapse this
/// setting exists to prevent, and it happens across processes where claim
/// detection offers nothing. An all-whitespace value would likewise become
/// "absent" without saying so. Rejecting says which of the two the operator
/// meant, at the only point where the answer is still recoverable.
///
/// An empty value is valid and means "not set".
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] if the value begins or ends with
/// Unicode whitespace.
pub fn validate_persistence_id(value: &str) -> Result<&str> {
    if value != value.trim() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "`persistence_id` must not begin or end with whitespace: it is a durable \
             key, and trimming it would silently merge two connections written as \
             different (or split one written as the same). Remove the surrounding \
             whitespace, or leave the setting out entirely",
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_discriminators_are_preserved() {
        for value in ["", "alice", "alice bob", "alice\tbob", "用户"] {
            assert_eq!(validate_persistence_id(value).unwrap(), value);
        }
    }

    #[test]
    fn surrounding_whitespace_is_rejected() {
        for value in [
            " alice",
            "alice ",
            "\talice",
            "alice\n",
            " ",
            "\u{a0}alice",
            "alice\u{2003}",
        ] {
            assert_eq!(
                validate_persistence_id(value).unwrap_err().code(),
                ErrorCode::InvalidArgument,
            );
        }
    }
}
