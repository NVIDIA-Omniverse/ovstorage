// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Connection configuration: the parsed [`HfConnectionConfig`], the address
//! parser that splits a routed `hf://` URL into a repo-relative entry and its
//! revision pin, repository-id and revision validation, and the config-field
//! helpers the kind descriptor is built from.

use std::collections::HashMap;

use ovstorage_plugin::content_cache::reqwest::parallel::ParallelReadConfig;
use ovstorage_plugin::*;

use crate::api::RepoType;

pub(crate) const DEFAULT_ENDPOINT: &str = "https://huggingface.co";
/// The origins a connection on the default endpoint accepts as spellings of
/// its root: exactly the URLs a user can realistically be holding for the
/// Hub. The canonical origin comes first, then the same host over cleartext
/// `http://`, the `www.` host over either scheme, and the Hub's short domain
/// `hf.co` (its share links and badges) over either scheme — each of the
/// five redirects to the canonical origin, so a pasted URL on any of them
/// names the same repository. Accepting a cleartext spelling never produces
/// a cleartext request: an alias `from` selects inbound addresses only, and
/// every request this plugin sends goes to `config.endpoint`.
const PUBLIC_HUB_ORIGINS: [&str; 6] = [
    DEFAULT_ENDPOINT,
    "http://huggingface.co",
    "https://www.huggingface.co",
    "http://www.huggingface.co",
    "https://hf.co",
    "http://hf.co",
];
/// Site-root path segments a model's web spelling must not begin with,
/// because this plugin already addresses something else under them:
/// `datasets/`, `spaces/` and `buckets/` carry the dataset, space and bucket
/// spellings, `api/`
/// carries every Hub API request, and `models/` is the listing those
/// requests mirror. The Hub reserves the names, so no model exists under
/// them — but a connection is built from syntactic configuration alone, and
/// a model configured as `datasets/<name>` would derive
/// `https://huggingface.co/datasets/<name>/`, a prefix that names a dataset
/// namespace and would capture URLs meant for other connections. Such a
/// model gets no web spelling; its `hf://` root is unaffected. This is the
/// collision set, not the Hub's route-root set: the Hub has many more
/// site-root routes (`docs`, `blog`, …), and a model there derives a prefix
/// nothing in ovstorage routes, which is harmless. Compared
/// case-insensitively, as the Hub matches namespaces.
const RESERVED_MODEL_NAMESPACES: [&str; 5] = ["api", "buckets", "datasets", "models", "spaces"];
/// Query key that pins an address to one git revision (branch, tag, or
/// commit sha). The whole tree snapshot is named by one pin, so pinned-prefix
/// listings propagate it onto every child address.
pub(crate) const PINNED_VERSION_KEYS: &[&str] = &["revision"];
/// The revision a repository connection serves when none is configured; a
/// host that pre-fills descriptor defaults sends it for a bucket too, where it
/// names nothing and is accepted as the absent value.
pub(crate) const DEFAULT_REVISION: &str = "main";
/// Config key that keeps a tokened connection on the read set: the token may
/// well be write-scoped, but this connection never writes.
pub(crate) const READ_ONLY_KEY: &str = "read_only";

/// One connection's parsed, validated configuration.
#[derive(Clone, Debug)]
pub struct HfConnectionConfig {
    pub(crate) repo_id: String,
    pub(crate) repo_type: RepoType,
    /// The git revision a repository connection serves by default. A Storage
    /// Bucket has no revisions; the field holds the descriptor default and is
    /// never put on the wire for one.
    pub(crate) revision: String,
    /// Endpoint origin with no trailing slash. Non-default values are
    /// restricted to loopback hosts (the hermetic-test seam).
    pub(crate) endpoint: String,
    /// Optional forward proxy for storage-origin metadata and data reads.
    pub(crate) content_cache: Option<ovstorage_plugin::content_cache::ContentCache>,
    pub(crate) parallel: ParallelReadConfig,
    /// Caller-facing root: `hf://{plural}/{repo_id}/`.
    pub(crate) address_root: Url,
    /// Decoded key of `address_root` (`"{repo_id}/"`), for relative-path
    /// extraction on the data path.
    root_key: String,
    /// Stack-wide product token (`name/version`) the host forwarded, led into
    /// the `User-Agent` of every client this connection builds.
    pub(crate) product_token: Option<String>,
    /// Whether the operator pinned this connection to the read set whatever
    /// its token can do.
    pub(crate) read_only: bool,
}

impl HfConnectionConfig {
    pub(crate) fn from_request(request: &ConnectionRequest) -> Result<Self> {
        let repo_id = required_text(&request.config, "repo_id")?;
        validate_repo_id(&repo_id)?;
        let repo_type = optional_text(&request.config, "repo_type")?
            .map(|text| RepoType::parse(&text))
            .transpose()?
            .unwrap_or(RepoType::Model);
        let revision = optional_text(&request.config, "revision")?
            .map(|text| {
                validate_revision(&text)?;
                Ok::<_, Error>(text)
            })
            .transpose()?
            .unwrap_or_else(|| DEFAULT_REVISION.to_string());
        // A bucket keeps no git history, so a revision names nothing there.
        // The descriptor default is accepted because hosts pre-fill defaults;
        // any other value is a misconfiguration surfaced at add time.
        if repo_type == RepoType::Bucket && revision != DEFAULT_REVISION {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "huggingface connection config 'revision' does not apply to a Storage Bucket",
            ));
        }
        let endpoint = match optional_url(&request.config, "endpoint")? {
            None => DEFAULT_ENDPOINT.to_string(),
            Some(url) => {
                if url.query().is_some() {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "huggingface connection config 'endpoint' must not carry a query",
                    ));
                }
                // An endpoint is an origin, never a credential channel; the
                // token field is. Credentials written here would be sent on
                // every request URL, and on a loopback endpoint they would
                // also be copied into the accepted-URL spelling the connection
                // row publishes, where `list_connections` returns them to any
                // caller.
                if !url.username().is_empty() || url.password().is_some() {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "huggingface connection config 'endpoint' must not carry credentials; \
                         supply the access token through the 'token' credential",
                    ));
                }
                let text = url.as_str().trim_end_matches('/').to_string();
                // Unlike the GCS loopback escape hatch, credentialed loopback
                // fixtures are allowed: the conformance and lifecycle suites
                // drive tokened flows against a scripted local server, and
                // sending a credential to a loopback host is the same
                // carve-out the HTTP plugin's transport validation blesses.
                if text == DEFAULT_ENDPOINT
                    || (matches!(url.scheme(), "http" | "https") && url_host_is_loopback(&url))
                {
                    text
                } else {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "huggingface connection config 'endpoint' is only supported for \
                         loopback test endpoints",
                    ));
                }
            }
        };
        let content_cache =
            ovstorage_plugin::content_cache::ContentCache::from_config(&request.config)?;
        let read_only = optional_bool(&request.config, READ_ONLY_KEY)?.unwrap_or(false);
        let address_root = address::parse(&format!("hf://{}/{repo_id}/", repo_type.plural()))?;
        let root_key = address::key_utf8(&address_root)?;
        Ok(Self {
            repo_id,
            repo_type,
            revision,
            endpoint,
            content_cache,
            parallel: ParallelReadConfig::from_config(&request.config)?,
            address_root,
            root_key,
            product_token: ovstorage_plugin::product_identity::product_token(&request.config),
            read_only,
        })
    }

    /// Whether this configuration lets a tokened connection mutate: not
    /// pinned read-only, and, for a repository, served from a branch. A
    /// Storage Bucket keeps no revisions, so only `read_only` applies to one.
    /// A 40-hex commit sha and a `refs/…` name are not branches the Hub
    /// commits onto; a tag cannot be told from a branch syntactically, so a
    /// tag-served connection advertises writes and the Hub's refusal is
    /// mapped at write time, like an IAM denial on S3.
    pub(crate) fn mutations_apply(&self) -> bool {
        self.mutation_refusal().is_none()
    }

    /// The refusal a mutation answers on this configuration before any
    /// request, or `None` when mutations apply. One predicate serves both the
    /// advertised set and the runtime gate, so the two cannot drift.
    pub(crate) fn mutation_refusal(&self) -> Option<Error> {
        if self.read_only {
            return Some(
                Error::new(
                    ErrorCode::Unsupported,
                    "this huggingface connection is configured read_only",
                )
                .with_next_action(
                    "remove read_only from the connection config to write with its token",
                ),
            );
        }
        // The revision rules are a repository's; a bucket's revision is never on the wire.
        if self.repo_type.is_bucket() {
            return None;
        }
        if crate::parse::is_commit_sha(&self.revision.to_ascii_lowercase()) {
            return Some(
                Error::new(
                    ErrorCode::Unsupported,
                    "this huggingface connection serves an immutable commit; commits need a \
                     branch",
                )
                .with_next_action("configure the connection's revision as a branch name"),
            );
        }
        if self.revision.starts_with("refs/") {
            return Some(
                Error::new(
                    ErrorCode::Unsupported,
                    "this huggingface connection serves a git ref the Hub does not commit onto",
                )
                .with_next_action("configure the connection's revision as a branch name"),
            );
        }
        None
    }

    /// The alternate URL prefixes this connection accepts as spellings of its
    /// `hf://{plural}/{repo_id}/` root — the value the layer stamps under
    /// [`ACCEPTED_URL_SPELLINGS_METADATA_KEY`] so an alias wrapper above can
    /// auto-generate hidden alias rules. Built from the same two components
    /// `api::resolve_url` uses when constructing request URLs — the endpoint
    /// origin and [`RepoType::resolve_prefix`] (a model sits at the site
    /// root, a dataset under `datasets/`, a space under `spaces/`) — so a
    /// spelling cannot drift from the wire path.
    ///
    /// - **Default endpoint**: the repository path on each of
    ///   [`PUBLIC_HUB_ORIGINS`].
    /// - **Any other endpoint** (loopback by construction, path included):
    ///   exactly the one shape the configuration describes, with no public
    ///   twin — the endpoint IS the origin. A loopback path is not a
    ///   capability token, which is the same carve-out the Azure plugin
    ///   makes for path-style Azurite.
    ///
    /// Deliberately excluded, as different resources rather than other
    /// spellings: `/api/…`, the search and namespace pages, and the Hub's
    /// web-view and download forms (`…/{blob,resolve,tree}/<rev>/<path>`),
    /// which carry a revision as a path segment that a prefix rewrite cannot
    /// move into the `?revision=` pin. A model whose namespace is one of
    /// [`RESERVED_MODEL_NAMESPACES`] gets no spelling at all: its web URL
    /// would begin with a segment this plugin already addresses something
    /// else under.
    pub(crate) fn alternate_url_prefixes(&self) -> Vec<Url> {
        if self.repo_type == RepoType::Model
            && let Some(namespace) = self.repo_id.split('/').next()
            && RESERVED_MODEL_NAMESPACES
                .iter()
                .any(|reserved| reserved.eq_ignore_ascii_case(namespace))
        {
            return Vec::new();
        }
        let tail = format!("{}{}/", self.repo_type.resolve_prefix(), self.repo_id);
        let own = [self.endpoint.as_str()];
        let origins: &[&str] = if self.endpoint == DEFAULT_ENDPOINT {
            &PUBLIC_HUB_ORIGINS
        } else {
            &own
        };
        // `address::parse` so the prefixes normalize exactly as the alias
        // layer parses its rule config; these shapes cannot fail it, but one
        // that somehow does is dropped rather than poisoning its neighbours.
        origins
            .iter()
            .filter_map(|origin| address::parse(&format!("{origin}/{tail}")).ok())
            .collect()
    }

    /// Resolve a routed caller address into a repo-relative entry reference.
    pub(crate) fn parse_hf_address(&self, addr: &Url) -> Result<HfEntryRef> {
        if addr.scheme() != "hf" {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "huggingface backend requires hf:// addresses",
            ));
        }
        if addr.host_str() != Some(self.repo_type.plural()) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "huggingface address host must be '{}' for this connection",
                    self.repo_type.plural()
                ),
            ));
        }
        if addr.port().is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "huggingface address must not carry a port",
            ));
        }
        // A bucket has no revisions, so no address modifier means anything on
        // one; refusing every key keeps a pin from being silently dropped.
        if self.repo_type == RepoType::Bucket && addr.query_pairs().next().is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "huggingface bucket address carries a modifier; Storage Buckets have no revisions",
            ));
        }
        // The only address modifier this backend honors is the revision pin;
        // an unknown query key would otherwise be silently dropped on the
        // wire, serving different bytes than the address names. An EMPTY pin
        // value is refused too — `extract_pinned_value` skips it, so it would
        // otherwise silently degrade to the connection default.
        for (key, value) in addr.query_pairs() {
            if !PINNED_VERSION_KEYS
                .iter()
                .any(|pin| pin.eq_ignore_ascii_case(&key))
            {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("huggingface address carries an unsupported modifier '?{key}='"),
                ));
            }
            if value.trim().is_empty() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("huggingface address modifier '?{key}=' carries no revision"),
                ));
            }
        }
        let revision_pin = extract_pinned_value(addr, PINNED_VERSION_KEYS);
        if let Some(pin) = revision_pin.as_deref() {
            validate_revision(pin)?;
        }
        let key = address::key_utf8(addr)?;
        let path = if key == self.root_key || format!("{key}/") == self.root_key {
            String::new()
        } else if let Some(rest) = key.strip_prefix(&self.root_key) {
            rest.to_string()
        } else {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "huggingface address is outside this connection's repository",
            ));
        };
        for segment in path.split('/') {
            if matches!(segment, "." | "..") {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "huggingface address must not carry '.' or '..' segments",
                ));
            }
        }
        Ok(HfEntryRef { path, revision_pin })
    }
}

/// A routed address, split into the repo-relative path (decoded; may carry a
/// trailing slash as a directory hint; empty = repo root) and the optional
/// caller revision pin.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HfEntryRef {
    pub(crate) path: String,
    pub(crate) revision_pin: Option<String>,
}

impl HfEntryRef {
    pub(crate) fn effective_revision<'a>(&'a self, config: &'a HfConnectionConfig) -> &'a str {
        self.revision_pin.as_deref().unwrap_or(&config.revision)
    }
}

fn validate_repo_id(repo_id: &str) -> Result<()> {
    let invalid = |detail: &str| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("huggingface repo_id must be 'namespace/name' ({detail})"),
        )
    };
    let mut parts = repo_id.split('/');
    let (Some(namespace), Some(name), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(invalid("exactly one '/' separator"));
    };
    for segment in [namespace, name] {
        if segment.is_empty() || segment.len() > 96 {
            return Err(invalid("each segment must be 1-96 characters"));
        }
        if !segment
            .chars()
            .next()
            .is_some_and(|ch| ch.is_ascii_alphanumeric())
        {
            return Err(invalid("each segment must start with a letter or digit"));
        }
        if !segment
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
        {
            return Err(invalid(
                "segments may contain only letters, digits, '.', '_', and '-'",
            ));
        }
        if segment.contains("..") {
            return Err(invalid("segments must not contain '..'"));
        }
    }
    Ok(())
}

fn validate_revision(revision: &str) -> Result<()> {
    if revision.trim().is_empty() {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "huggingface revision must not be empty",
        ));
    }
    // Reject anything a git ref cannot contain (git-check-ref-format's core
    // set) plus all whitespace, so an unusable revision fails at connect/add
    // time with `InvalidArgument` rather than surfacing later as a Hub 404.
    if revision.contains("..")
        || revision.chars().any(|ch| {
            ch.is_whitespace()
                || ch.is_control()
                || matches!(ch, '?' | '#' | '\\' | '~' | '^' | ':' | '*' | '[')
        })
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "huggingface revision must be a git ref: no whitespace, control characters, \
             '..', or any of '?#\\~^:*['",
        ));
    }
    Ok(())
}

fn required_text(config: &HashMap<String, ConfigValue>, key: &str) -> Result<String> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            Ok(value.trim().to_string())
        }
        Some(ConfigValue::String(_)) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("huggingface connection config '{key}' must not be empty"),
        )),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("huggingface connection config '{key}' must be text"),
        )),
        None => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("missing required huggingface connection config '{key}'"),
        )),
    }
}

fn optional_text(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Option<String>> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            Ok(Some(value.trim().to_string()))
        }
        Some(ConfigValue::String(_)) | None => Ok(None),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("huggingface connection config '{key}' must be text"),
        )),
    }
}

/// A boolean key: a `Bool`, or the text `true`/`false` a TOML host or an
/// interactive `connect` may hand over; anything else is refused.
fn optional_bool(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Option<bool>> {
    match config.get(key) {
        None => Ok(None),
        Some(ConfigValue::Bool(value)) => Ok(Some(*value)),
        Some(ConfigValue::String(value)) => match value.trim() {
            "" => Ok(None),
            text if text.eq_ignore_ascii_case("true") => Ok(Some(true)),
            text if text.eq_ignore_ascii_case("false") => Ok(Some(false)),
            _ => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("huggingface connection config '{key}' must be true or false"),
            )),
        },
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("huggingface connection config '{key}' must be true or false"),
        )),
    }
}

fn optional_url(config: &HashMap<String, ConfigValue>, key: &str) -> Result<Option<Url>> {
    match config.get(key) {
        Some(ConfigValue::String(value)) if !value.trim().is_empty() => {
            Ok(Some(address::parse(value.trim())?))
        }
        Some(ConfigValue::String(_)) | None => Ok(None),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("huggingface connection config '{key}' must be a URL string"),
        )),
    }
}

pub(crate) fn url_host_is_loopback(url: &Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    // `host_str` keeps an IPv6 literal's brackets (`[::1]`); strip them so
    // the `IpAddr` parse sees the address itself.
    let host = host
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host);
    host.parse::<std::net::IpAddr>()
        .map(|addr| addr.is_loopback())
        .unwrap_or(false)
}

pub(crate) fn text_field(
    key: &str,
    display_name: &str,
    required: bool,
    example: Option<&str>,
    help: Option<&str>,
    advanced: bool,
) -> ConfigField {
    ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Text,
        required,
        default: None,
        help: help.map(str::to_string),
        example: example.map(str::to_string),
        group: Some("provider".into()),
        advanced,
    }
}

pub(crate) fn url_field(
    key: &str,
    display_name: &str,
    required: bool,
    example: Option<&str>,
    help: Option<&str>,
    advanced: bool,
) -> ConfigField {
    ConfigField {
        key: key.into(),
        display_name: display_name.into(),
        kind: ConfigFieldKind::Url,
        required,
        default: None,
        help: help.map(str::to_string),
        example: example.map(str::to_string),
        group: Some("provider".into()),
        advanced,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::__test_only_parse_config;
    use crate::api;
    use crate::http::{HTTP_USER_AGENT, user_agent};

    fn config_map(entries: &[(&str, &str)]) -> HashMap<String, ConfigValue> {
        entries
            .iter()
            .map(|(key, value)| (key.to_string(), ConfigValue::String(value.to_string())))
            .collect()
    }

    fn demo_config() -> HfConnectionConfig {
        __test_only_parse_config(&config_map(&[("repo_id", "acme/demo")])).unwrap()
    }

    #[test]
    fn config_defaults_fill_type_revision_and_endpoint() {
        let config = demo_config();
        assert_eq!(config.repo_type, RepoType::Model);
        assert_eq!(config.revision, "main");
        assert_eq!(config.endpoint, "https://huggingface.co");
        assert_eq!(config.address_root.as_str(), "hf://models/acme/demo/");
    }

    #[test]
    fn repo_id_validation_refuses_malformed_ids() {
        for bad in [
            "acme",
            "acme/demo/extra",
            "/demo",
            "acme/",
            ".hidden/demo",
            "acme/de mo",
            "acme/de?mo",
            "a..b/demo",
        ] {
            let err = __test_only_parse_config(&config_map(&[("repo_id", bad)])).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "repo_id {bad:?}");
        }
        for good in ["acme/demo", "Acme-Corp/Model_1.5", "a/b"] {
            __test_only_parse_config(&config_map(&[("repo_id", good)]))
                .unwrap_or_else(|err| panic!("repo_id {good:?} refused: {err:?}"));
        }
    }

    #[test]
    fn repo_type_enum_rejects_unknown_values() {
        let err = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("repo_type", "notebook"),
        ]))
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let config = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("repo_type", "dataset"),
        ]))
        .unwrap();
        assert_eq!(config.address_root.as_str(), "hf://datasets/acme/demo/");
    }

    #[test]
    fn a_non_default_endpoint_must_be_loopback() {
        let err = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("endpoint", "https://hub.example.com"),
        ]))
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let config = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("endpoint", "http://127.0.0.1:8080/"),
        ]))
        .unwrap();
        assert_eq!(config.endpoint, "http://127.0.0.1:8080");
        let config = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("endpoint", "https://huggingface.co/"),
        ]))
        .unwrap();
        assert_eq!(config.endpoint, "https://huggingface.co");
        // IPv6 loopback counts: `host_str` keeps the brackets, the gate
        // strips them before parsing.
        let config = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("endpoint", "http://[::1]:8080/"),
        ]))
        .unwrap();
        assert_eq!(config.endpoint, "http://[::1]:8080");
    }

    /// An endpoint is an origin, never a credential channel: with userinfo it
    /// would be sent on every request URL and, on a loopback endpoint, be
    /// copied into the spelling the connection row publishes. Refused at
    /// parse time, and the refusal never echoes the secret.
    #[test]
    fn an_endpoint_with_credentials_is_refused_without_echo() {
        for endpoint in [
            "http://alice:secret-value@127.0.0.1:8080",
            "http://alice@127.0.0.1:8080/",
            "http://:secret-value@[::1]:8080",
            "https://alice:secret-value@huggingface.co",
        ] {
            let err = __test_only_parse_config(&config_map(&[
                ("repo_id", "acme/demo"),
                ("endpoint", endpoint),
            ]))
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{endpoint}");
            assert!(
                !err.message().contains("secret-value") && !err.message().contains("alice"),
                "the refusal must not echo the credential: {}",
                err.message()
            );
        }
    }

    /// The stack-wide product identity the host forwards under
    /// `ovstorage_product_name` / `ovstorage_product_version` is parsed onto
    /// the connection config and leads this plugin's own token in the
    /// `User-Agent` every client the connection builds sends.
    #[test]
    fn forwarded_product_identity_leads_the_user_agent() {
        // Absent a declared identity, the plugin's own token stands alone.
        assert_eq!(user_agent(None), HTTP_USER_AGENT);

        let config = config_with(&[
            (
                ovstorage_plugin::product_identity::PRODUCT_NAME_KEY,
                "AcmeApp",
            ),
            (
                ovstorage_plugin::product_identity::PRODUCT_VERSION_KEY,
                "4.2",
            ),
        ]);
        assert_eq!(config.product_token.as_deref(), Some("AcmeApp/4.2"));
        assert_eq!(
            user_agent(config.product_token.as_deref()),
            format!("AcmeApp/4.2 {HTTP_USER_AGENT}")
        );
    }

    fn prefixes(config: &HfConnectionConfig) -> Vec<String> {
        config
            .alternate_url_prefixes()
            .iter()
            .map(|url| url.as_str().to_string())
            .collect()
    }

    fn config_with(entries: &[(&str, &str)]) -> HfConnectionConfig {
        let mut all = vec![("repo_id", "acme/demo")];
        all.extend_from_slice(entries);
        __test_only_parse_config(&config_map(&all)).unwrap()
    }

    /// The default endpoint accepts the Hub's own repository URL on every
    /// public origin a user can hold, the signed origin first.
    #[test]
    fn the_default_endpoint_generates_the_six_public_hub_spellings() {
        assert_eq!(
            PUBLIC_HUB_ORIGINS[0], DEFAULT_ENDPOINT,
            "the signed origin leads the set"
        );
        let expected = [
            "https://huggingface.co/acme/demo/",
            "http://huggingface.co/acme/demo/",
            "https://www.huggingface.co/acme/demo/",
            "http://www.huggingface.co/acme/demo/",
            "https://hf.co/acme/demo/",
            "http://hf.co/acme/demo/",
        ];
        assert_eq!(prefixes(&demo_config()), expected);
        // An explicitly configured default endpoint normalizes to the default
        // and yields the same set.
        assert_eq!(
            prefixes(&config_with(&[("endpoint", "https://huggingface.co/")])),
            expected
        );
    }

    /// The web path follows the Hub's layout — models at the site root,
    /// datasets and spaces under their plural — never the `hf://` host.
    #[test]
    fn datasets_and_spaces_spellings_carry_their_web_path_prefix() {
        let dataset = prefixes(&config_with(&[("repo_type", "dataset")]));
        assert_eq!(dataset.len(), 6);
        assert_eq!(dataset[0], "https://huggingface.co/datasets/acme/demo/");
        assert!(
            dataset
                .iter()
                .all(|spelling| spelling.ends_with("/datasets/acme/demo/"))
        );
        let space = prefixes(&config_with(&[("repo_type", "space")]));
        assert_eq!(space[0], "https://huggingface.co/spaces/acme/demo/");
        assert!(
            space
                .iter()
                .all(|spelling| spelling.ends_with("/spaces/acme/demo/"))
        );
        assert!(
            prefixes(&demo_config())
                .iter()
                .all(|spelling| !spelling.contains("/models/"))
        );
    }

    /// A non-default endpoint is the origin itself: exactly its own shape,
    /// path included, and no public twin.
    #[test]
    fn a_loopback_endpoint_generates_exactly_its_own_shape() {
        assert_eq!(
            prefixes(&config_with(&[("endpoint", "http://127.0.0.1:8080/")])),
            ["http://127.0.0.1:8080/acme/demo/"]
        );
        assert_eq!(
            prefixes(&config_with(&[("endpoint", "http://[::1]:8080/hub")])),
            ["http://[::1]:8080/hub/acme/demo/"]
        );
        assert_eq!(
            prefixes(&config_with(&[
                ("repo_type", "dataset"),
                ("endpoint", "http://127.0.0.1:8080"),
            ])),
            ["http://127.0.0.1:8080/datasets/acme/demo/"]
        );
    }

    /// A model whose namespace is a Hub route root would spell itself on top
    /// of the dataset, space, or API URL space; it gets no web spelling, on
    /// any endpoint, while datasets and spaces under such a namespace keep
    /// theirs (their web path is already disambiguated by the plural) and
    /// the model's canonical root is untouched.
    #[test]
    fn a_model_in_a_reserved_hub_namespace_generates_no_web_spelling() {
        for namespace in ["datasets", "spaces", "api", "models", "buckets", "Datasets"] {
            let repo_id = format!("{namespace}/acme");
            let model = __test_only_parse_config(&config_map(&[("repo_id", &repo_id)])).unwrap();
            assert!(
                prefixes(&model).is_empty(),
                "{repo_id} must generate no web spelling"
            );
            assert_eq!(
                model.address_root.as_str(),
                format!("hf://models/{repo_id}/"),
                "the canonical root is unaffected"
            );
            let loopback = __test_only_parse_config(&config_map(&[
                ("repo_id", &repo_id),
                ("endpoint", "http://127.0.0.1:8080"),
            ]))
            .unwrap();
            assert!(
                prefixes(&loopback).is_empty(),
                "{repo_id} on a loopback endpoint"
            );
        }
        assert_eq!(
            prefixes(&config_with(&[
                ("repo_id", "datasets/acme"),
                ("repo_type", "dataset"),
            ]))[0],
            "https://huggingface.co/datasets/datasets/acme/",
            "a dataset under such a namespace keeps its spelling"
        );
        assert_eq!(
            prefixes(&config_with(&[
                ("repo_id", "api/acme"),
                ("repo_type", "space")
            ]))[0],
            "https://huggingface.co/spaces/api/acme/"
        );
    }

    /// The origin and repository path the plugin resolves content against is
    /// always an accepted spelling, so the two derivations cannot drift.
    #[test]
    fn the_resolve_url_starts_with_the_accepted_spelling() {
        for config in [
            demo_config(),
            config_with(&[("repo_type", "dataset")]),
            config_with(&[("repo_type", "space")]),
            config_with(&[("endpoint", "http://127.0.0.1:8080")]),
        ] {
            let spelling = &prefixes(&config)[0];
            let resolve = api::resolve_url(&config, "main", "weights/model.bin");
            assert!(
                resolve.starts_with(spelling),
                "{resolve} does not start with {spelling}"
            );
        }
        let bucket = config_with(&[("repo_type", "bucket")]);
        let spelling = &prefixes(&bucket)[0];
        let resolve = api::bucket_resolve_url(&bucket, "data/part.bin");
        assert!(
            resolve.starts_with(spelling),
            "{resolve} does not start with {spelling}"
        );
    }

    /// A bucket connection roots on the `buckets` host, keeps no revision,
    /// and spells its Hub web URL on the six public origins like a repository.
    #[test]
    fn a_bucket_connection_roots_at_hf_buckets_and_spells_six_origins() {
        let bucket = config_with(&[("repo_type", "bucket")]);
        assert_eq!(bucket.repo_type, RepoType::Bucket);
        assert_eq!(bucket.address_root.as_str(), "hf://buckets/acme/demo/");
        assert_eq!(
            prefixes(&bucket),
            [
                "https://huggingface.co/buckets/acme/demo/",
                "http://huggingface.co/buckets/acme/demo/",
                "https://www.huggingface.co/buckets/acme/demo/",
                "http://www.huggingface.co/buckets/acme/demo/",
                "https://hf.co/buckets/acme/demo/",
                "http://hf.co/buckets/acme/demo/",
            ]
        );
        assert_eq!(
            prefixes(&config_with(&[
                ("repo_type", "bucket"),
                ("endpoint", "http://127.0.0.1:8080"),
            ])),
            ["http://127.0.0.1:8080/buckets/acme/demo/"]
        );
    }

    /// A bucket has no revisions: the descriptor default rides along because
    /// hosts pre-fill defaults, and any other value is refused at add time.
    #[test]
    fn a_bucket_connection_accepts_only_the_default_revision() {
        let absent = config_with(&[("repo_type", "bucket")]);
        assert_eq!(absent.revision, DEFAULT_REVISION);
        let default = config_with(&[("repo_type", "bucket"), ("revision", "main")]);
        assert_eq!(default.revision, DEFAULT_REVISION);
        for revision in [
            "dev",
            "refs/pr/1",
            "0123456789abcdef0123456789abcdef01234567",
        ] {
            let err = __test_only_parse_config(&config_map(&[
                ("repo_id", "acme/demo"),
                ("repo_type", "bucket"),
                ("revision", revision),
            ]))
            .unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{revision}");
        }
    }

    /// `read_only` is a bool or its text spelling; anything else is refused
    /// at add time rather than read as "false".
    #[test]
    fn read_only_accepts_a_bool_or_its_text_and_refuses_other_values() {
        assert!(!demo_config().read_only, "absent means writable");
        let mut config = config_map(&[("repo_id", "acme/demo")]);
        config.insert("read_only".into(), ConfigValue::Bool(true));
        assert!(__test_only_parse_config(&config).unwrap().read_only);
        assert!(config_with(&[("read_only", "TRUE")]).read_only);
        assert!(!config_with(&[("read_only", "false")]).read_only);
        assert!(!config_with(&[("read_only", "")]).read_only);
        let err = __test_only_parse_config(&config_map(&[
            ("repo_id", "acme/demo"),
            ("read_only", "yes"),
        ]))
        .unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        let mut config = config_map(&[("repo_id", "acme/demo")]);
        config.insert("read_only".into(), ConfigValue::Int(1));
        let err = __test_only_parse_config(&config).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    /// Mutations apply to a branch of a repository that is not pinned
    /// read-only, and to a Storage Bucket that is not: a commit sha (in
    /// either case), a `refs/…` name and the `read_only` key each take the
    /// write gate away, and the revision rules never reach a bucket.
    #[test]
    fn mutations_apply_to_a_writable_branch_or_a_bucket_unless_read_only() {
        assert!(demo_config().mutations_apply());
        assert!(config_with(&[("revision", "dev")]).mutations_apply());
        assert!(
            config_with(&[("revision", "v1.0")]).mutations_apply(),
            "a tag is not told apart"
        );
        assert!(!config_with(&[("read_only", "true")]).mutations_apply());
        assert!(
            !config_with(&[("revision", "0123456789abcdef0123456789abcdef01234567")])
                .mutations_apply()
        );
        assert!(
            !config_with(&[("revision", "0123456789ABCDEF0123456789ABCDEF01234567")])
                .mutations_apply(),
            "an upper-case sha is still a sha"
        );
        assert!(!config_with(&[("revision", "refs/pr/1")]).mutations_apply());
        assert!(!config_with(&[("revision", "refs/convert/parquet")]).mutations_apply());
        assert!(
            config_with(&[("repo_type", "bucket")]).mutations_apply(),
            "a bucket takes writes through its token"
        );
        assert!(!config_with(&[("repo_type", "bucket"), ("read_only", "true")]).mutations_apply());
        let refusal = config_with(&[("repo_type", "bucket"), ("read_only", "true")])
            .mutation_refusal()
            .unwrap();
        assert_eq!(refusal.code(), ErrorCode::Unsupported);
        assert!(refusal.next_action().is_some());
    }

    /// No modifier means anything on a bucket address: a revision pin, the
    /// shared carried keys, and an unknown key are all refused alike, and a
    /// plain address parses to its bucket-relative path with no pin.
    #[test]
    fn a_bucket_address_refuses_every_modifier() {
        let bucket = config_with(&[("repo_type", "bucket")]);
        for modifier in [
            "revision=main",
            "revision=abc",
            "versionId=1",
            "download=true",
        ] {
            let addr =
                address::parse(&format!("hf://buckets/acme/demo/data/a.bin?{modifier}")).unwrap();
            let err = bucket.parse_hf_address(&addr).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{modifier}");
        }
        let plain = address::parse("hf://buckets/acme/demo/data/a.bin").unwrap();
        assert_eq!(
            bucket.parse_hf_address(&plain).unwrap(),
            HfEntryRef {
                path: "data/a.bin".into(),
                revision_pin: None,
            }
        );
        let repo_host = address::parse("hf://models/acme/demo/data/a.bin").unwrap();
        assert_eq!(
            bucket.parse_hf_address(&repo_host).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    /// What the alias layer hands the plugin after rewriting a Hub URL onto
    /// the root: the pin rides through, the slash-less repository root is the
    /// root, a web-view infix is an in-repository path, and a carried selector
    /// this backend does not read is refused rather than dropped.
    #[test]
    fn a_projected_pinned_address_round_trips_through_the_parser() {
        let config = demo_config();
        let from = config.alternate_url_prefixes()[0].clone();
        let rewrite = |spelling: &str| {
            address::replace_prefix(
                &address::parse(spelling).unwrap(),
                &from,
                &config.address_root,
            )
            .unwrap()
        };
        let pinned = rewrite(
            "https://huggingface.co/acme/demo/config.json?revision=refs%2Fconvert%2Fparquet",
        );
        assert_eq!(
            pinned.as_str(),
            "hf://models/acme/demo/config.json?revision=refs%2Fconvert%2Fparquet"
        );
        assert_eq!(
            config.parse_hf_address(&pinned).unwrap(),
            HfEntryRef {
                path: "config.json".into(),
                revision_pin: Some("refs/convert/parquet".into()),
            }
        );
        assert_eq!(
            config
                .parse_hf_address(&rewrite("https://huggingface.co/acme/demo"))
                .unwrap()
                .path,
            ""
        );
        assert_eq!(
            config
                .parse_hf_address(&rewrite(
                    "https://huggingface.co/acme/demo/blob/main/config.json"
                ))
                .unwrap()
                .path,
            "blob/main/config.json"
        );
        let foreign = rewrite("https://huggingface.co/acme/demo/config.json?versionId=1");
        assert_eq!(
            config.parse_hf_address(&foreign).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn addresses_resolve_paths_and_pins() {
        let config = demo_config();
        let addr = address::parse("hf://models/acme/demo/weights/model.bin?revision=abc").unwrap();
        let entry_ref = config.parse_hf_address(&addr).unwrap();
        assert_eq!(entry_ref.path, "weights/model.bin");
        assert_eq!(entry_ref.revision_pin.as_deref(), Some("abc"));
        assert_eq!(entry_ref.effective_revision(&config), "abc");

        let root = address::parse("hf://models/acme/demo/").unwrap();
        let entry_ref = config.parse_hf_address(&root).unwrap();
        assert_eq!(entry_ref.path, "");
        assert_eq!(entry_ref.effective_revision(&config), "main");

        let dir = address::parse("hf://models/acme/demo/weights/").unwrap();
        assert_eq!(config.parse_hf_address(&dir).unwrap().path, "weights/");
    }

    #[test]
    fn addresses_with_unknown_modifiers_are_refused() {
        let config = demo_config();
        let addr = address::parse("hf://models/acme/demo/a.txt?versionId=3").unwrap();
        let err = config.parse_hf_address(&addr).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
        // An EMPTY pin is refused too — silently degrading it to the
        // connection default would serve different bytes than the address
        // names.
        let addr = address::parse("hf://models/acme/demo/a.txt?revision=").unwrap();
        let err = config.parse_hf_address(&addr).unwrap_err();
        assert_eq!(err.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn addresses_outside_the_repo_are_refused() {
        let config = demo_config();
        for bad in [
            "hf://models/other/repo/a.txt",
            "hf://datasets/acme/demo/a.txt",
            "s3://models/acme/demo/a.txt",
        ] {
            let addr = address::parse(bad).unwrap();
            let err = config.parse_hf_address(&addr).unwrap_err();
            assert_eq!(err.code(), ErrorCode::InvalidArgument, "{bad}");
        }
    }
}
