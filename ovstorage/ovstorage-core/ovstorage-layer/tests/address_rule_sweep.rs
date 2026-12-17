// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Exhaustive sweeps of the address rule over small token grammars: `%2F` is a
//! separator, unreserved escapes decode, dot segments are removed the way a
//! browser does, separator runs collapse, and only a climb above the root is
//! refused.
//!
//! String entry is checked against an independent implementation of the rule;
//! reference resolution is checked against the absolute spelling of each
//! reference. Every accepted address re-enters at typed `Stack` entry
//! unchanged and keeps the host it was written with.

use ovstorage_layer::{resolve_rfc3986_reference, try_canonicalize, try_canonicalize_parsed};
use percent_encoding::percent_decode;
use url::Url;

const SEGMENTS: &[&str] = &[
    "..",
    ".",
    "%2e",
    "%2E%2e",
    ".%2e",
    "x",
    "y",
    "+",
    "%2B",
    "x%2Fy",
    "..%2F",
    "%2F",
    "",
    "%2e%2e%2F",
    "a%2F..",
    // A stray `%` before an escape: the text decodes once.
    "%4%31",
    "%2%46",
    "%%2F",
    "%",
];

fn canonical(raw: &str) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|e| format!("parse: {e}"))?;
    try_canonicalize_parsed(raw, url)
        .map(|url| url.to_string())
        .map_err(|e| e.message().to_owned())
}

/// The rule on a fully decoded path, written independently of the library:
/// RFC 3986 §5.2.4 with an empty segment as a segment, `None` for a climb
/// above the root, then separator runs collapsed.
fn rule(path: &[u8]) -> Option<Vec<u8>> {
    let segments: Vec<&[u8]> = path[1..].split(|byte| *byte == b'/').collect();
    let mut out: Vec<&[u8]> = Vec::new();
    let mut trailing_slash = false;
    for (i, segment) in segments.iter().enumerate() {
        let last = i + 1 == segments.len();
        match *segment {
            b"." => trailing_slash = last,
            b".." => {
                out.pop()?;
                trailing_slash = last;
            }
            segment => {
                out.push(segment);
                trailing_slash = false;
            }
        }
    }
    let mut joined = Vec::new();
    for segment in out {
        joined.push(b'/');
        joined.extend_from_slice(segment);
    }
    if trailing_slash || joined.is_empty() {
        joined.push(b'/');
    }
    let mut collapsed: Vec<u8> = Vec::with_capacity(joined.len());
    for byte in joined {
        if !(byte == b'/' && collapsed.last() == Some(&b'/')) {
            collapsed.push(byte);
        }
    }
    Some(collapsed)
}

#[test]
fn string_entry_follows_the_rule() {
    let prefixes = [
        "s3://b",
        "https://h",
        "broker://h",
        "file://srv",
        "broker:",
        "file:",
    ];
    let mut failures = Vec::new();
    for prefix in prefixes {
        for a in SEGMENTS {
            // `broker:` + `//` would spell an authority.
            if !prefix.contains("//") && a.is_empty() {
                continue;
            }
            for b in SEGMENTS {
                for c in SEGMENTS {
                    let path = format!("/{a}/{b}/{c}");
                    let raw = format!("{prefix}{path}");
                    let parsed = Url::parse(&raw).unwrap();
                    let decoded: Vec<u8> = percent_decode(path.as_bytes()).collect();
                    match (
                        try_canonicalize_parsed(&raw, parsed.clone()),
                        rule(&decoded),
                    ) {
                        (Ok(url), Some(expected)) => {
                            let got: Vec<u8> = percent_decode(url.path().as_bytes()).collect();
                            if got != expected {
                                failures.push(format!(
                                    "{raw}: {url}, rule gives {}",
                                    String::from_utf8_lossy(&expected)
                                ));
                            }
                            assert_eq!(try_canonicalize(url.clone()).unwrap(), url, "{raw}");
                            assert_eq!(url.host_str(), parsed.host_str(), "{raw}");
                        }
                        (Err(_), None) => {}
                        // The one refusal besides a climb: an authority-less
                        // path that a URL parser, reading `%2F` opaque,
                        // recomposes with a leading `//` (`broker:/.//x`).
                        (Err(err), Some(_))
                            if !prefix.contains("//")
                                && err.message().contains("gain an authority") => {}
                        (Err(err), Some(expected)) => failures.push(format!(
                            "{raw}: refused ({}), rule gives {}",
                            err.message(),
                            String::from_utf8_lossy(&expected)
                        )),
                        (Ok(url), None) => {
                            failures.push(format!("{raw}: accepted as {url}, but it climbs"));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn references_resolve_as_their_absolute_spelling() {
    let bases = [
        "s3://b/a/",
        "https://h/a/",
        "broker:/a/",
        "broker://h/a/",
        "file:///C:/a/",
        "file://srv/C%3A/a/",
        "file:/a/",
        "file:///a/",
        "file://srv/a/",
    ];
    let segments: Vec<&str> = SEGMENTS
        .iter()
        .copied()
        .chain(["%43:", "C:", "C|"])
        .collect();
    let mut failures = Vec::new();
    for base in bases {
        let base_url = Url::parse(base).unwrap();
        let root = match base.find("://") {
            Some(at) => {
                let after = &base[at + 3..];
                &base[..at + 3 + after.find('/').unwrap()]
            }
            None => &base[..=base.find(':').unwrap()],
        };
        for a in &segments {
            for b in &segments {
                for c in &segments {
                    for reference in [
                        format!("{a}/{b}/{c}"),
                        format!("{a}/{b}"),
                        format!("/{a}/{b}/{c}"),
                    ] {
                        // A leading `//` is a network-path reference, and a
                        // first segment with `:` is a scheme.
                        if reference.starts_with("//")
                            || reference.split('/').next().unwrap().contains(':')
                        {
                            continue;
                        }
                        let absolute = if reference.starts_with('/') {
                            format!("{root}{reference}")
                        } else {
                            format!("{base}{reference}")
                        };
                        let resolved = resolve_rfc3986_reference(base, &reference)
                            .map_err(|e| e.message().to_owned())
                            .and_then(|resolved| canonical(&resolved));
                        let direct = canonical(&absolute);
                        if let Ok(direct) = &direct {
                            let url = Url::parse(direct).unwrap();
                            assert_eq!(
                                url.host_str().filter(|host| !host.is_empty()),
                                base_url.host_str().filter(|host| !host.is_empty()),
                                "{absolute} gained or lost a host"
                            );
                        }
                        let agree = match (&resolved, &direct) {
                            (Ok(resolved), Ok(direct)) => resolved == direct,
                            (Err(_), Err(_)) => true,
                            _ => false,
                        };
                        if !agree {
                            failures.push(format!(
                                "{base} + {reference:?}: {resolved:?}; {absolute}: {direct:?}"
                            ));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
