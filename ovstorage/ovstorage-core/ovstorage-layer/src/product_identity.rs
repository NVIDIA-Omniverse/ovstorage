// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Product identity shared by hosts and backends through reserved config keys.
//!
//! Hosts declare the identity once per stack. Backend factories separate these
//! keys from static connection settings and retain them for runtime connections,
//! probes and anonymous clients. They are excluded from stable connection IDs.

use std::collections::HashMap;

use crate::{ConfigValue, Error, ErrorCode, Result};

/// Config key carrying the declared product name.
///
/// cbindgen:ignore
// Shared by native hosts and plugins through the existing config-map ABI.
pub const PRODUCT_NAME_KEY: &str = "ovstorage_product_name";

/// Config key carrying the declared product version.
///
/// cbindgen:ignore
// Shared by native hosts and plugins through the existing config-map ABI.
pub const PRODUCT_VERSION_KEY: &str = "ovstorage_product_version";

/// Immutable stack metadata, separate from connection settings.
///
/// Both fields are typed strings, so the accessor view, the re-injected config
/// values and the rendered token always agree.
#[derive(Clone, Debug, Default)]
pub struct ProductIdentity {
    name: Option<String>,
    version: Option<String>,
}

impl ProductIdentity {
    /// Construct the host declaration. A version without a name emits no token.
    pub fn new(name: Option<String>, version: Option<String>) -> Self {
        Self { name, version }
    }

    /// Separate metadata before deciding whether a layer seeds a connection.
    ///
    /// # Errors
    ///
    /// A reserved key carrying a non-string value fails the build with
    /// `InvalidArgument`, matching how wrong-typed layer config is treated
    /// elsewhere, rather than silently emitting no product token.
    pub fn take(config: &mut HashMap<String, ConfigValue>) -> Result<Self> {
        Ok(Self {
            name: take_string(config, PRODUCT_NAME_KEY)?,
            version: take_string(config, PRODUCT_VERSION_KEY)?,
        })
    }

    /// Apply the complete host declaration with precedence over caller values.
    pub fn apply(&self, config: &mut HashMap<String, ConfigValue>) {
        if self.name.is_none() && self.version.is_none() {
            return;
        }
        config.remove(PRODUCT_NAME_KEY);
        config.remove(PRODUCT_VERSION_KEY);
        if let Some(name) = &self.name {
            config.insert(PRODUCT_NAME_KEY.into(), ConfigValue::String(name.clone()));
        }
        if let Some(version) = &self.version {
            config.insert(
                PRODUCT_VERSION_KEY.into(),
                ConfigValue::String(version.clone()),
            );
        }
    }

    /// The declared name, preserving absent and blank values for serialization.
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The declared version, preserving absent and blank values for serialization.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// Render the sanitized HTTP product token.
    pub fn token(&self) -> Option<String> {
        render_token(
            non_blank(self.name.as_deref()),
            non_blank(self.version.as_deref()),
        )
    }
}

/// Whether a key carries product metadata rather than connection identity.
pub fn is_product_identity_key(key: &str) -> bool {
    matches!(key, PRODUCT_NAME_KEY | PRODUCT_VERSION_KEY)
}

/// Remove `key`, requiring a string when present.
fn take_string(config: &mut HashMap<String, ConfigValue>, key: &str) -> Result<Option<String>> {
    match config.remove(key) {
        None => Ok(None),
        Some(ConfigValue::String(value)) => Ok(Some(value)),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("product identity '{key}' must be a string"),
        )),
    }
}

fn non_blank(value: Option<&str>) -> Option<&str> {
    value.filter(|value| !value.trim().is_empty())
}

/// A configured, non-blank string value for `key`.
fn config_str<'a>(config: &'a HashMap<String, ConfigValue>, key: &str) -> Option<&'a str> {
    match config.get(key) {
        Some(ConfigValue::String(value)) => non_blank(Some(value.as_str())),
        _ => None,
    }
}

/// Reduce a caller-supplied value to a single RFC 7231 `token`: keep ASCII
/// alphanumerics and `-._+~` — a deliberate subset of `tchar` that leaves out
/// the punctuation (`!#$%&'*^|` and the backtick) log parsers and allow-lists
/// tend to treat specially — and replace every other character with `_`. A
/// name or version chosen by a host is therefore incapable of injecting a
/// header break, whitespace, or a second product token into the field it
/// lands in.
fn sanitize_token(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '.' | '_' | '+' | '~') {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    out
}

fn render_token(name: Option<&str>, version: Option<&str>) -> Option<String> {
    let name = sanitize_token(name?);
    match version {
        Some(version) => Some(format!("{name}/{}", sanitize_token(version))),
        None => Some(name),
    }
}

/// The `name/version` product token drawn from a resolved config map, or
/// `None` when no product name was configured. A configured version with no
/// name yields nothing: a bare version is not a product token.
pub fn product_token(config: &HashMap<String, ConfigValue>) -> Option<String> {
    render_token(
        config_str(config, PRODUCT_NAME_KEY),
        config_str(config, PRODUCT_VERSION_KEY),
    )
}

/// Lead a redirect request's `User-Agent` with the product token.
///
/// Shared by every backend that hands the host an `HttpRequest` to follow: a
/// `User-Agent` already present (matched case-insensitively) is prefixed with
/// the token unless it already leads with it, and an absent one is added.
/// Without a token the headers pass through unchanged.
pub fn redirect_headers(
    token: Option<&str>,
    mut headers: Vec<(String, String)>,
) -> Vec<(String, String)> {
    let Some(token) = token else {
        return headers;
    };
    if let Some((_, agent)) = headers
        .iter_mut()
        .find(|(name, _)| name.eq_ignore_ascii_case("user-agent"))
    {
        if agent.split_whitespace().next() != Some(token) {
            *agent = format!("{token} {agent}");
        }
    } else {
        headers.push(("User-Agent".into(), token.to_string()));
    }
    headers
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(pairs: &[(&str, &str)]) -> HashMap<String, ConfigValue> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), ConfigValue::String(v.to_string())))
            .collect()
    }

    #[test]
    fn name_and_version_render_a_slash_token() {
        let token = product_token(&config(&[
            (PRODUCT_NAME_KEY, "AcmeApp"),
            (PRODUCT_VERSION_KEY, "1.2.3"),
        ]));
        assert_eq!(token.as_deref(), Some("AcmeApp/1.2.3"));
    }

    #[test]
    fn name_only_renders_a_bare_token() {
        let token = product_token(&config(&[(PRODUCT_NAME_KEY, "AcmeApp")]));
        assert_eq!(token.as_deref(), Some("AcmeApp"));
    }

    #[test]
    fn version_without_name_yields_nothing() {
        assert_eq!(
            product_token(&config(&[(PRODUCT_VERSION_KEY, "1.2.3")])),
            None
        );
    }

    #[test]
    fn blank_values_are_absent() {
        assert_eq!(product_token(&config(&[(PRODUCT_NAME_KEY, "   ")])), None);
    }

    #[test]
    fn missing_keys_yield_nothing() {
        assert_eq!(product_token(&HashMap::new()), None);
    }

    #[test]
    fn a_header_break_cannot_survive_sanitization() {
        // A CR/LF or a space would end the token or the header line; each such
        // byte is replaced, so the field stays one product token.
        let token = product_token(&config(&[
            (PRODUCT_NAME_KEY, "evil\r\nX-Injected: 1"),
            (PRODUCT_VERSION_KEY, "9 9/9"),
        ]));
        assert_eq!(token.as_deref(), Some("evil__X-Injected__1/9_9_9"));
    }

    #[test]
    fn take_captures_strings_and_apply_reinjects_the_same_values() {
        let mut source = config(&[
            (PRODUCT_NAME_KEY, "AcmeApp"),
            (PRODUCT_VERSION_KEY, "1.2.3"),
            ("bucket", "b"),
        ]);
        let identity = ProductIdentity::take(&mut source).unwrap();
        assert_eq!(source.len(), 1);
        assert_eq!(identity.name(), Some("AcmeApp"));
        assert_eq!(identity.version(), Some("1.2.3"));
        assert_eq!(identity.token().as_deref(), Some("AcmeApp/1.2.3"));

        let mut target = config(&[(PRODUCT_NAME_KEY, "CallerOverride")]);
        identity.apply(&mut target);
        assert_eq!(product_token(&target).as_deref(), Some("AcmeApp/1.2.3"));

        // An empty declaration leaves caller values alone.
        let mut untouched = config(&[(PRODUCT_NAME_KEY, "CallerOverride")]);
        ProductIdentity::default().apply(&mut untouched);
        assert_eq!(product_token(&untouched).as_deref(), Some("CallerOverride"));
    }

    #[test]
    fn take_rejects_non_string_reserved_values() {
        for value in [ConfigValue::Int(107), ConfigValue::Bool(true)] {
            for key in [PRODUCT_NAME_KEY, PRODUCT_VERSION_KEY] {
                let mut config = HashMap::from([(key.to_string(), value.clone())]);
                let err = ProductIdentity::take(&mut config).unwrap_err();
                assert_eq!(err.code(), ErrorCode::InvalidArgument);
                assert!(err.to_string().contains(key), "{err}");
            }
        }
    }

    #[test]
    fn redirect_headers_lead_with_the_token_once() {
        let token = Some("Kit/107.1");
        let added = redirect_headers(token, vec![("host".into(), "h".into())]);
        assert_eq!(
            added,
            vec![
                ("host".to_string(), "h".to_string()),
                ("User-Agent".to_string(), "Kit/107.1".to_string()),
            ]
        );
        let prefixed = redirect_headers(token, vec![("user-agent".into(), "sdk/1".into())]);
        assert_eq!(prefixed[0].1, "Kit/107.1 sdk/1");
        let deduped = redirect_headers(token, prefixed.clone());
        assert_eq!(deduped, prefixed);
        let untouched = redirect_headers(None, vec![("host".into(), "h".into())]);
        assert_eq!(untouched, vec![("host".to_string(), "h".to_string())]);
    }
}
