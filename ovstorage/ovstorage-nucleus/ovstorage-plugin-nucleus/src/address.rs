// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_plugin::{Error, ErrorCode, Result, Url, address};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};

pub(crate) const NUCLEUS_KIND: &str = "nucleus";
pub(crate) const NUCLEUS_SCHEME: &str = "omniverse";

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct NucleusTarget {
    pub server: String,
    pub path: String,
    pub branch: Option<String>,
    pub checkpoint: Option<u64>,
}

pub(crate) fn server_from_authority(addr: &Url) -> Result<String> {
    if addr.scheme() != NUCLEUS_SCHEME {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus addresses must use omniverse://",
        ));
    }
    let host = addr.host_str().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus address is missing a server",
        )
    })?;
    if host.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus address is missing a server",
        ));
    }
    Ok(match addr.port() {
        Some(port) => format!("{}:{}", host.to_ascii_lowercase(), port),
        None => host.to_ascii_lowercase(),
    })
}

pub(crate) fn parse_nucleus_address(addr: &Url) -> Result<NucleusTarget> {
    let server = server_from_authority(addr)?;
    // omni1 expects the literal (percent-decoded) path, with the leading '/'.
    let raw_path = addr.path();
    if raw_path.is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus address must include a path",
        ));
    }
    // `address::key_utf8` strips the leading slash; rebuild it. Root ('/')
    // returns "" and rebuilds to "/". The path is serialized on the omni1 wire
    // as a `String`, so a key that is not valid UTF-8 is refused here rather
    // than collapsed into one the server would resolve to a different node.
    let path = format!("/{}", address::key_utf8(addr)?);

    let (branch, checkpoint) = match addr.query() {
        Some(selector) => parse_checkpoint_selector(selector)?,
        None => (None, None),
    };

    Ok(NucleusTarget {
        server,
        path,
        branch,
        checkpoint,
    })
}

/// Percent-encode set for a branch emitted into a URL query component.
///
/// RFC 3986 unreserved characters (`A-Z a-z 0-9 - . _ ~`) are left as-is;
/// every other byte — including the separators `% & # + /` — is
/// percent-encoded. UTF-8 is preserved byte-for-byte by
/// [`utf8_percent_encode`].
const BRANCH_ENCODE_SET: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Encode a branch selector as `branch&checkpoint` (default branch: `&checkpoint`),
/// ready for [`Url::set_query`]. The branch text is percent-encoded exactly
/// once; the checkpoint id is plain digits.
pub(crate) fn checkpoint_selector(branch: Option<&str>, checkpoint: u64) -> String {
    match branch {
        Some(branch) => {
            let encoded = utf8_percent_encode(branch, &BRANCH_ENCODE_SET).collect::<String>();
            format!("{encoded}&{checkpoint}")
        }
        None => format!("&{checkpoint}"),
    }
}

/// Parse a checkpoint selector's query into `(branch, checkpoint)`.
///
/// `branch` is percent-decoded exactly once (no form-decoding of literal `+`)
/// and must be valid UTF-8 (`InvalidArgument` otherwise). The reserved spellings
/// `?&N`, `?checkpoint=N` and `?N` carry no branch; `?branch&N` carries the
/// (possibly empty) branch text.
fn parse_checkpoint_selector(query: &str) -> Result<(Option<String>, Option<u64>)> {
    if query.is_empty() {
        return Ok((None, None));
    }
    if let Some(value) = query.strip_prefix('&') {
        return Ok((None, Some(parse_checkpoint_id(value)?)));
    }
    if let Some(value) = query.strip_prefix("checkpoint=") {
        return Ok((None, Some(parse_checkpoint_id(value)?)));
    }
    if query.chars().all(|ch| ch.is_ascii_digit()) {
        return Ok((None, Some(parse_checkpoint_id(query)?)));
    }
    let mut parts = query.split('&');
    let branch = parts.next().unwrap_or_default();
    let checkpoint = parts.next().ok_or_else(|| {
        Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus checkpoint selector must be ?&N, ?checkpoint=N, ?N, or ?branch&N",
        )
    })?;
    if parts.next().is_some() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus checkpoint selector has too many components",
        ));
    }
    let branch = if branch.is_empty() {
        None
    } else {
        // Percent-decode the branch exactly once. `+` is literal, not a space
        // (no form-decoding). Refuse bytes that are not valid UTF-8 after
        // decoding so the semantic text is preserved on the wire.
        let decoded = percent_decode_str(branch).decode_utf8().map_err(|_| {
            Error::new(
                ErrorCode::InvalidArgument,
                "Nucleus branch is not valid UTF-8",
            )
        })?;
        Some(decoded.to_string())
    };
    Ok((branch, Some(parse_checkpoint_id(checkpoint)?)))
}

fn parse_checkpoint_id(value: &str) -> Result<u64> {
    if value.is_empty() || !value.chars().all(|ch| ch.is_ascii_digit()) {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus checkpoint id must be an unsigned integer",
        ));
    }
    value.parse::<u64>().map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            "Nucleus checkpoint id is out of range",
        )
    })
}

pub(crate) fn canonical_server_from_root(root: &Url) -> Result<String> {
    parse_nucleus_address(root).map(|target| target.server)
}

pub(crate) fn path_is_under_prefix(path: &str, prefix: &str) -> bool {
    prefix == "/"
        || path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fragment names the same node, so an address carrying one is served.
    ///
    /// This parser sits on the path every verb takes, after canonicalization
    /// has already stripped the fragment — so a rejection here could not fire,
    /// which is worse than no check because a reader takes it for a live
    /// guarantee. Its message named a checkpoint-in-fragment syntax that never
    /// existed; nothing anywhere reads one.
    #[test]
    fn an_address_written_with_a_fragment_names_the_node_without_it() {
        let with =
            parse_nucleus_address(&address::parse("omniverse://server/p#x").unwrap()).unwrap();
        let without =
            parse_nucleus_address(&address::parse("omniverse://server/p").unwrap()).unwrap();
        assert_eq!(with.path, "/p");
        assert_eq!(with.path, without.path);
        assert_eq!(with.server, without.server);
    }

    /// The control: a checkpoint selector is query syntax and still parses.
    #[test]
    fn a_checkpoint_selector_is_read_from_the_query() {
        let target =
            parse_nucleus_address(&address::parse("omniverse://server/p?checkpoint=7").unwrap())
                .unwrap();
        assert_eq!(target.checkpoint, Some(7));
    }

    /// The spellings the backend emits for a pinned address (`?&N` on the
    /// default branch, `?branch&N` otherwise) parse back to the same branch
    /// and checkpoint, so a reported pin can be dereferenced as-is.
    #[test]
    fn checkpoint_selector_spellings_round_trip() {
        let default_branch =
            parse_nucleus_address(&address::parse("omniverse://server/p?&12").unwrap()).unwrap();
        assert_eq!(
            (default_branch.branch, default_branch.checkpoint),
            (None, Some(12))
        );

        let named = parse_nucleus_address(&address::parse("omniverse://server/p?main&12").unwrap())
            .unwrap();
        assert_eq!(
            (named.branch, named.checkpoint),
            (Some("main".to_string()), Some(12))
        );
    }

    /// Round-trip every branch spelling through canonical `address::parse`
    /// plus both selector functions (`checkpoint_selector` emission and
    /// `parse_checkpoint_selector` parsing) without changing the branch text.
    #[test]
    fn branch_names_round_trip_through_selector_functions() {
        for branch in [
            "Alice",
            "fix%41",
            "100%",
            "a&b",
            "a+b",
            "x/y",
            "checkpoint=x",
            "a'b@c",
            "é",
            "%41lice",
        ] {
            let encoded = checkpoint_selector(Some(branch), 7);
            let target = parse_nucleus_address(
                &address::parse(&format!("omniverse://server/p?{encoded}")).unwrap(),
            )
            .unwrap();
            assert_eq!(
                (target.branch.as_deref(), target.checkpoint),
                (Some(branch), Some(7)),
                "branch {branch:?} did not round-trip from selector {encoded:?}",
            );
        }
    }

    /// `?%41lice&7` selects the literal branch `Alice` (percent-decoded once).
    #[test]
    fn percent_encoded_branch_decodes_once() {
        let target =
            parse_nucleus_address(&address::parse("omniverse://server/p?%41lice&7").unwrap())
                .unwrap();
        assert_eq!(
            (target.branch.as_deref(), target.checkpoint),
            (Some("Alice"), Some(7))
        );
    }

    /// `%2541lice` is the literal branch `%41lice`, not `Alice` (single
    /// decode only).
    #[test]
    fn double_percent_is_literal_percent() {
        let target =
            parse_nucleus_address(&address::parse("omniverse://server/p?%2541lice&7").unwrap())
                .unwrap();
        assert_eq!(
            (target.branch.as_deref(), target.checkpoint),
            (Some("%41lice"), Some(7))
        );
    }

    /// `a+b` stays `a+b`: `+` is literal, never form-decoded to a space.
    #[test]
    fn plus_is_literal_not_a_space() {
        let target =
            parse_nucleus_address(&address::parse("omniverse://server/p?a%2Bb&7").unwrap())
                .unwrap();
        assert_eq!(
            (target.branch.as_deref(), target.checkpoint),
            (Some("a+b"), Some(7))
        );
    }

    /// Non-UTF-8 percent bytes are refused.
    #[test]
    fn invalid_utf8_branch_is_rejected() {
        let error = parse_nucleus_address(&address::parse("omniverse://server/p?%C3&7").unwrap())
            .unwrap_err();
        assert_eq!(error.code(), ovstorage_plugin::ErrorCode::InvalidArgument);
    }
}
