// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Aggregate Stack diagnostic state for operators and agents.

use std::collections::BTreeMap;
use std::sync::Arc;

use ovstorage::ext::LayerExt;
use ovstorage::{ConfigValue, ConnectionAuthState, Error, ErrorCode, Stack, redact_message};
use serde::{Deserialize, Serialize};

const OPERATION: &str = "doctor";

#[derive(Debug, Clone, Serialize)]
pub struct DoctorReport {
    pub ovstorage_version: String,
    pub backend_kinds: Vec<BackendKindEntry>,
    pub connections: Vec<ConnectionEntry>,
    pub address_roots: Vec<AddressRootEntry>,
    pub aliases: Vec<AliasEntry>,
    /// Nodes more than one layer publishes. Empty in a healthy graph.
    pub contested_roots: Vec<ContestedRootEntry>,
}

#[derive(Debug, Clone, Serialize)]
pub struct BackendKindEntry {
    pub kind: String,
    pub display_name: String,
    pub description: Option<String>,
    pub supports_runtime_add: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConnectionEntry {
    pub id: String,
    pub backend_kind: String,
    pub display_name: String,
    pub addresses: Vec<String>,
    pub auth_state_kind: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct AddressRootEntry {
    pub address: String,
    pub backend_kind: String,
    pub display_name: Option<String>,
    pub visibility: String,
    /// The connection serving this root, spelled as `ConnectionEntry::id` is
    /// so the two sections cross-reference. `None` for a root no connection
    /// owns: a static route, an alias projection, or a scheme fallback.
    pub connection_id: Option<String>,
    /// The root's `user_metadata`, keyed in sorted order so the report is
    /// stable across runs. A scheme fallback root carries its marker here, and
    /// that marker is the only thing in the report that tells a granted
    /// `s3:///` apart from an ordinary hostless root.
    pub user_metadata: BTreeMap<String, String>,
}

impl From<ovstorage::RootInfo> for AddressRootEntry {
    fn from(r: ovstorage::RootInfo) -> Self {
        AddressRootEntry {
            address: redact_message(r.root.as_str()).into_owned(),
            backend_kind: redact_message(&r.layer_kind).into_owned(),
            display_name: r.display_name.map(|s| redact_message(&s).into_owned()),
            visibility: format!("{:?}", r.visibility),
            connection_id: r.connection_id.map(|id| id.0),
            // Both halves are operator- or plugin-authored free text, so each
            // is scrubbed the way every other free-text field here is.
            user_metadata: r
                .user_metadata
                .iter()
                .map(|(key, value)| {
                    (
                        redact_message(key).into_owned(),
                        redact_message(value).into_owned(),
                    )
                })
                .collect(),
        }
    }
}

/// One address root that two or more layers publish — only one of them can
/// serve it, and the others are unreachable with their credentials unused.
///
/// Reported here because it is the state an operator cannot otherwise see: the
/// route table shadows the losers, so reads keep working and nothing in a
/// successful command says a layer is dead. The router logs it too, but a log
/// line at startup is gone by the time anyone asks what is wrong.
#[derive(Debug, Clone, Serialize)]
pub struct ContestedRootEntry {
    /// Origin only: a route prefix's path and query can each carry a secret
    /// that no redaction list recognises.
    pub origin: String,
    /// The layers publishing it, in the order the graph aggregated them — the
    /// first is the one that serves.
    ///
    /// Each is the layer INSTANCE name (`[ovstorage.layers.<name>]`, what an
    /// operator edits) where the published root reports one, and the backend
    /// KIND where it does not — a loaded plugin's `list_address_roots` is not
    /// host-filled with `owning_target` the way its `root_info_for` is, so two
    /// contesting `http` layers currently read as `http, http`. That still says
    /// how many layers are fighting and over which origin, which is what makes
    /// the finding actionable; the router's own report names the instances,
    /// because at the aggregation the association is still in hand.
    pub layers: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AliasEntry {
    pub id: String,
    pub from: String,
    pub to: String,
    pub visibility: String,
}

pub async fn run(stack: Arc<Stack>, json: bool) -> ovstorage::Result<()> {
    let report = gather(stack.as_ref()).await?;
    if json {
        emit_json(&report)?;
    } else {
        emit_human(&report);
    }
    Ok(())
}

pub async fn gather(stack: &Stack) -> ovstorage::Result<DoctorReport> {
    Ok(DoctorReport {
        ovstorage_version: env!("CARGO_PKG_VERSION").to_string(),
        backend_kinds: gather_backend_kinds(stack)?,
        connections: gather_connections(stack).await?,
        address_roots: gather_address_roots(stack).await?,
        aliases: gather_aliases(stack)?,
        contested_roots: gather_contested_roots(stack).await?,
    })
}

pub fn gather_backend_kinds(stack: &Stack) -> ovstorage::Result<Vec<BackendKindEntry>> {
    Ok(stack
        .list_backend_kinds()?
        .into_iter()
        .map(|d| BackendKindEntry {
            kind: redact_message(&d.kind).into_owned(),
            display_name: redact_message(&d.display_name).into_owned(),
            description: d.description.map(|s| redact_message(&s).into_owned()),
            supports_runtime_add: d.supports_runtime_add,
        })
        .collect())
}

pub async fn gather_connections(stack: &Stack) -> ovstorage::Result<Vec<ConnectionEntry>> {
    let connections = stack.list_connections(None).await?;
    Ok(connections
        .into_iter()
        .map(|c| ConnectionEntry {
            id: c.id.0,
            backend_kind: redact_message(&c.backend_kind).into_owned(),
            display_name: redact_message(&c.display_name).into_owned(),
            addresses: c
                .current_addresses
                .into_iter()
                .map(|u| redact_message(u.as_str()).into_owned())
                .collect(),
            auth_state_kind: auth_state_kind(&c.auth_state).to_string(),
        })
        .collect())
}

pub async fn gather_address_roots(stack: &Stack) -> ovstorage::Result<Vec<AddressRootEntry>> {
    let roots = stack.list_address_roots(None).await?;
    Ok(roots.into_iter().map(AddressRootEntry::from).collect())
}

/// Find the address roots more than one layer publishes.
///
/// Compared by NODE, matching the route table and the router's own refusal:
/// `assets` and `assets/` are one node, while a broader root that merely
/// contains another is independently routable and is not contested.
///
/// The graph-wide refusal covers connections ADDED through it; a connection a
/// backend builds from its own `[ovstorage.layers.<name>]` block is installed
/// before the router exists, and one arriving on a child's update stream never
/// passes an add either. Both land here, which is why this reads the published
/// roots rather than trusting that nothing could have collided.
pub async fn gather_contested_roots(stack: &Stack) -> ovstorage::Result<Vec<ContestedRootEntry>> {
    let roots = stack.list_address_roots(None).await?;
    let mut contested: Vec<ContestedRootEntry> = Vec::new();
    for (index, root) in roots.iter().enumerate() {
        let sharers: Vec<&ovstorage::RootInfo> = roots
            .iter()
            .filter(|other| ovstorage::address::same_node(&other.root, &root.root))
            .collect();
        if sharers.len() < 2 {
            continue;
        }
        // Report each contested node once, from its first appearance.
        if roots
            .iter()
            .take(index)
            .any(|earlier| ovstorage::address::same_node(&earlier.root, &root.root))
        {
            continue;
        }
        contested.push(ContestedRootEntry {
            origin: ovstorage::origin_only(&root.root),
            layers: sharers
                .iter()
                .map(|r| {
                    let name = r.owning_target.as_deref().unwrap_or(&r.layer_kind);
                    redact_message(name).into_owned()
                })
                .collect(),
        });
    }
    Ok(contested)
}

/// Surface the operator-declared alias rewrite rules the stack was built with.
///
/// Post-O the `alias` layer's rules are config-declarable
/// (`[[ovstorage.layers.<name>.aliases]] from=… to=…`), so an empty list would
/// hide exactly the rewrite rules that explain why addresses resolve the way
/// they do. There is no runtime alias-introspection slot on the `Layer` API, so
/// the rules are read back from the built stack's spec — the same
/// `ConfigValue::Toml` fragment the alias factory parses. Each rule's reported
/// visibility is always `Visible`: presentation belongs to a separate `hide`
/// layer and is reflected by the address-root report rather than alias rules.
pub fn gather_aliases(stack: &Stack) -> ovstorage::Result<Vec<AliasEntry>> {
    let mut entries = Vec::new();
    for layer in stack
        .spec()
        .layers
        .iter()
        .filter(|l| l.kind == ovstorage::layers::ALIAS_KIND)
    {
        let rules = parse_toml_config::<AliasRuleSet>(layer.config.get("aliases"))?;
        for (index, rule) in rules.aliases.into_iter().enumerate() {
            entries.push(AliasEntry {
                id: format!("{}[{}]", layer.name, index),
                from: redact_message(&rule.from).into_owned(),
                to: redact_message(&rule.to).into_owned(),
                visibility: "Visible".to_string(),
            });
        }
    }
    Ok(entries)
}

#[derive(Default, Deserialize)]
struct AliasRuleSet {
    #[serde(default, alias = "rule")]
    aliases: Vec<AliasRuleToml>,
}

#[derive(Deserialize)]
struct AliasRuleToml {
    from: String,
    to: String,
}

/// Parse an alias-layer `ConfigValue::Toml` config fragment into `T`. Absent or
/// non-Toml config yields the default (empty rule set) so a partially-configured
/// alias layer still reports whatever rules it does declare.
fn parse_toml_config<T: Default + serde::de::DeserializeOwned>(
    value: Option<&ConfigValue>,
) -> ovstorage::Result<T> {
    match value {
        Some(ConfigValue::Toml(text)) => toml::from_str(text).map_err(|err| {
            Error::new(
                ErrorCode::Internal,
                format!("alias layer config could not be parsed: {err}"),
            )
        }),
        _ => Ok(T::default()),
    }
}

fn auth_state_kind(auth_state: &ConnectionAuthState) -> &'static str {
    match auth_state {
        ConnectionAuthState::Authenticated { .. } => "Authenticated",
        ConnectionAuthState::AwaitingAuth { .. } => "AwaitingAuth",
        ConnectionAuthState::AuthFailed { .. } => "AuthFailed",
        ConnectionAuthState::Anonymous => "Anonymous",
    }
}

fn emit_human(r: &DoctorReport) {
    println!("ovstorage doctor");
    println!("================");
    println!("Version: {}", r.ovstorage_version);
    println!();

    println!("Backend kinds declared: {}", r.backend_kinds.len());
    for k in &r.backend_kinds {
        println!("  - {} ({})", k.display_name, k.kind);
        if let Some(desc) = &k.description {
            println!("    {desc}");
        }
    }
    println!();

    println!("Connections: {}", r.connections.len());
    for c in &r.connections {
        println!("  - {} [{}]", c.display_name, c.backend_kind);
        println!("    id={} auth={}", c.id, c.auth_state_kind);
        for a in &c.addresses {
            println!("    addr={a}");
        }
    }
    println!();

    println!("Address roots: {}", r.address_roots.len());
    for a in &r.address_roots {
        let name = a.display_name.as_deref().unwrap_or("(unnamed)");
        let connection = a
            .connection_id
            .as_deref()
            .map(|id| format!(" connection={id}"))
            .unwrap_or_default();
        println!(
            "  - {} ({}) [{}] visibility={}{connection}",
            a.address, a.backend_kind, name, a.visibility
        );
        if !a.user_metadata.is_empty() {
            let pairs: Vec<String> = a
                .user_metadata
                .iter()
                .map(|(key, value)| format!("{key}={value}"))
                .collect();
            println!("    metadata: {}", pairs.join(" "));
        }
    }
    println!();

    if !r.contested_roots.is_empty() {
        println!("Contested address roots: {}", r.contested_roots.len());
        for c in &r.contested_roots {
            println!(
                "  - {} is published by {} layers ({}); only the first serves it, \
                 the rest are unreachable",
                c.origin,
                c.layers.len(),
                c.layers.join(", "),
            );
        }
        println!();
    }

    println!("Aliases: {}", r.aliases.len());
    for al in &r.aliases {
        println!(
            "  - {} -> {} (id={} visibility={})",
            al.from, al.to, al.id, al.visibility
        );
    }
}

fn emit_json(r: &DoctorReport) -> ovstorage::Result<()> {
    let env = ovstorage_envelope::Envelope::ok(OPERATION, r);
    let text = serde_json::to_string_pretty(&env).map_err(|err| {
        Error::new(
            ErrorCode::Internal,
            format!("envelope serialization failed: {err}"),
        )
    })?;
    println!("{text}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A stack built from operator-declared `[[ovstorage.layers.alias.aliases]]`
    /// rules surfaces them through `gather_aliases` (regression for the
    /// always-empty stub, which hid config-declared rewrite rules).
    #[tokio::test]
    async fn gather_aliases_surfaces_operator_declared_rules() {
        let tmp = tempfile::tempdir().unwrap();
        let root = ovstorage::Url::from_directory_path(tmp.path()).unwrap();
        let toml = format!(
            r#"
[ovstorage]
root = "alias"

[ovstorage.layers.alias]
kind = "alias"
inner = "file"

[[ovstorage.layers.alias.aliases]]
from = "ov:///pub/"
to = "{root}"

[ovstorage.layers.file]
kind = "file"

[[ovstorage.connections]]
backend_kind = "file"

[ovstorage.connections.config]
root = "{root}"
"#
        );
        let cfg = ovstorage::StackConfig::from_toml_str(&toml).unwrap();
        let factories = vec![ovstorage::LoadedLayerFactory::Wrapper(std::sync::Arc::new(
            ovstorage_plugin_core::AliasWrapperFactory::default(),
        ))];
        let stack = ovstorage::host::build_stack(&cfg, factories).await.unwrap();

        let aliases = gather_aliases(&stack).unwrap();
        assert_eq!(
            aliases.len(),
            1,
            "expected the one declared rule: {aliases:?}"
        );
        assert_eq!(aliases[0].from, "ov:///pub/");
        assert!(
            aliases[0].to.starts_with("file:"),
            "rewrite target should be the physical root: {}",
            aliases[0].to
        );
        assert_eq!(aliases[0].visibility, "Visible");
    }

    /// A scheme fallback root is the one root whose meaning lives entirely in
    /// fields the report did not carry: it owns no connection, and its marker
    /// rides `user_metadata`. Without both, `s3:///` in the roots section would
    /// read as an ordinary hostless route.
    #[test]
    fn doctor_address_root_entry_serializes_connection_id_and_user_metadata() {
        let root = ovstorage::fallback::scheme_fallback_root(
            "s3",
            "s3",
            ovstorage::Capabilities::empty(),
            None,
        )
        .unwrap();
        let json = serde_json::to_value(AddressRootEntry::from(root)).unwrap();

        assert_eq!(json["address"], "s3:///");
        assert_eq!(json["backend_kind"], "s3");
        assert_eq!(json["visibility"], "Hidden");
        assert!(
            json["connection_id"].is_null(),
            "a fallback owns no connection: {json}"
        );
        assert_eq!(
            json["user_metadata"][ovstorage::fallback::SCHEME_FALLBACK_METADATA_KEY],
            ovstorage::fallback::SCHEME_FALLBACK_ANONYMOUS,
        );
        assert_eq!(
            json["user_metadata"].as_object().map(serde_json::Map::len),
            Some(1),
            "the marker is the root's only metadata: {json}"
        );
    }

    /// The id is carried in the same spelling `connections[].id` uses, so an
    /// operator can pair a root with the connection serving it by eye.
    #[test]
    fn doctor_address_root_entry_carries_the_owning_connection_id() {
        let root = ovstorage::RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: ovstorage::address::parse("s3://bucket/").unwrap(),
            display_name: Some("bucket".into()),
            layer_kind: "s3".into(),
            connection_id: Some(ovstorage::ConnectionId("c1".into())),
            owning_target: Some("s3".into()),
            capabilities: ovstorage::Capabilities::empty(),
            range_read_strategy: ovstorage::RangeReadStrategy::default(),
            source: ovstorage::RouteSource::Static {
                layer: ovstorage::ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: ovstorage::AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: ovstorage::UserMetadata::new(),
        };
        let json = serde_json::to_value(AddressRootEntry::from(root)).unwrap();

        assert_eq!(json["connection_id"], "c1");
        assert_eq!(json["user_metadata"], serde_json::json!({}));
    }
}
