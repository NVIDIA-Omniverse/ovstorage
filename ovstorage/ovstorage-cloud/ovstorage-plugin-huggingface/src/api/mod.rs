// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Hub wire layer: endpoint URL builders, response JSON models, `Link`-header
//! pagination, and the `x-error-code` sanitizer.
//!
//! Everything here is string-in/string-out with no I/O of its own; the request
//! bodies live in [`crate::HfBackend`] so every send funnels through one
//! error-mapping seam.

use ovstorage_plugin::{Error, ErrorCode, Result, Url};

mod bucket;
mod commit;
mod lfs;
mod repo;

pub(crate) use bucket::*;
pub(crate) use commit::*;
pub(crate) use lfs::*;
pub(crate) use repo::*;

/// Which kind of Hub repository a connection serves. Decides both the
/// `/api/{plural}/…` segment and the `hf://{plural}/…` caller-facing host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RepoType {
    Model,
    Dataset,
    Space,
    /// A Storage Bucket: flat, unversioned object storage the Hub serves
    /// beside its git repositories. It has no revisions and no commit
    /// history, so none of the revision-taking endpoints apply to it.
    Bucket,
}

impl RepoType {
    pub(crate) fn parse(text: &str) -> Result<Self> {
        match text {
            "model" => Ok(Self::Model),
            "dataset" => Ok(Self::Dataset),
            "space" => Ok(Self::Space),
            "bucket" => Ok(Self::Bucket),
            other => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "huggingface repo_type '{other}' is not one of 'model', 'dataset', 'space', \
                     'bucket'"
                ),
            )),
        }
    }

    /// The plural spelling used by both the `/api/{plural}` URL family and the
    /// `hf://{plural}/…` address host.
    pub(crate) fn plural(self) -> &'static str {
        match self {
            Self::Model => "models",
            Self::Dataset => "datasets",
            Self::Space => "spaces",
            Self::Bucket => "buckets",
        }
    }

    /// Whether this connection serves a Storage Bucket rather than a git
    /// repository.
    pub(crate) fn is_bucket(self) -> bool {
        self == Self::Bucket
    }

    /// The content-resolution URL prefix: models resolve at the site root,
    /// datasets and spaces under their plural.
    pub(crate) fn resolve_prefix(self) -> &'static str {
        match self {
            Self::Model => "",
            Self::Dataset => "datasets/",
            Self::Space => "spaces/",
            Self::Bucket => "buckets/",
        }
    }
}

/// Percent-encode a revision for use as ONE path segment. A ref such as
/// `refs/pr/1` carries slashes that must not create URL path structure.
pub(crate) fn enc_rev(revision: &str) -> String {
    urlencoding::encode(revision).into_owned()
}

/// Percent-encode a repo-relative path, preserving its segment structure.
pub(crate) fn enc_path(path: &str) -> String {
    path.split('/')
        .map(|segment| urlencoding::encode(segment).into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// `GET` — token validity check.
pub(crate) fn whoami_url(endpoint: &str) -> String {
    format!("{endpoint}/api/whoami-v2")
}

/// The `rel="next"` target of a `Link` response header, or `None` when the
/// page is the last one.
///
/// The next-URL is followed with this connection's bearer, so a target on a
/// foreign origin is refused rather than followed: a response header must not
/// be able to steer credentialed requests off the configured endpoint.
pub(crate) fn parse_link_next(
    headers: &reqwest::header::HeaderMap,
    endpoint: &str,
) -> Result<Option<Url>> {
    let Some(raw) = headers
        .get(reqwest::header::LINK)
        .and_then(|value| value.to_str().ok())
    else {
        return Ok(None);
    };
    for part in raw.split(',') {
        let mut sections = part.split(';');
        let Some(target) = sections.next() else {
            continue;
        };
        let target = target.trim();
        let Some(target) = target
            .strip_prefix('<')
            .and_then(|rest| rest.strip_suffix('>'))
        else {
            continue;
        };
        let is_next = sections.any(|param| {
            let param = param.trim();
            param == "rel=\"next\"" || param == "rel=next"
        });
        if !is_next {
            continue;
        }
        let next = Url::parse(target).map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "huggingface pagination Link header carries an unparsable next URL",
            )
        })?;
        let origin = Url::parse(endpoint).map_err(|_| {
            Error::new(
                ErrorCode::Internal,
                "huggingface endpoint is not an absolute URL",
            )
        })?;
        if next.scheme() != origin.scheme()
            || next.host_str() != origin.host_str()
            || next.port_or_known_default() != origin.port_or_known_default()
        {
            return Err(Error::new(
                ErrorCode::Internal,
                "huggingface pagination Link header points off the configured endpoint; \
                 refusing to follow it",
            ));
        }
        return Ok(Some(next));
    }
    Ok(None)
}

/// The sanitized `x-error-code` response header, when present. Only the
/// alphanumeric/`_`/`-` charset survives and the value is capped, so a
/// hostile header cannot smuggle free text into an error message.
pub(crate) fn error_code_header(headers: &reqwest::header::HeaderMap) -> Option<String> {
    let raw = headers.get("x-error-code")?.to_str().ok()?;
    let cleaned: String = raw
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-'))
        .take(64)
        .collect();
    if cleaned.is_empty() {
        None
    } else {
        Some(cleaned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_header_pagination_parses_rel_next() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::LINK,
            "<https://huggingface.co/api/models/acme/demo/tree/main?cursor=abc>; rel=\"next\""
                .parse()
                .unwrap(),
        );
        let next = parse_link_next(&headers, "https://huggingface.co")
            .unwrap()
            .expect("next link");
        assert_eq!(
            next.as_str(),
            "https://huggingface.co/api/models/acme/demo/tree/main?cursor=abc"
        );
        assert!(
            parse_link_next(&reqwest::header::HeaderMap::new(), "https://huggingface.co")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn link_header_on_a_foreign_origin_is_refused() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert(
            reqwest::header::LINK,
            "<https://evil.example/steal>; rel=\"next\""
                .parse()
                .unwrap(),
        );
        let err = parse_link_next(&headers, "https://huggingface.co").unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
    }

    #[test]
    fn error_code_header_is_sanitized() {
        let mut headers = reqwest::header::HeaderMap::new();
        headers.insert("x-error-code", "RepoNotFound".parse().unwrap());
        assert_eq!(error_code_header(&headers).as_deref(), Some("RepoNotFound"));
        let mut hostile = reqwest::header::HeaderMap::new();
        hostile.insert(
            "x-error-code",
            "Gated Repo: visit https://evil.example".parse().unwrap(),
        );
        assert_eq!(
            error_code_header(&hostile).as_deref(),
            Some("GatedRepovisithttpsevilexample")
        );
        assert!(error_code_header(&reqwest::header::HeaderMap::new()).is_none());
    }
}
