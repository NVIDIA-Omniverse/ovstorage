// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Presentation-only route hiding.
//!
//! `HideWrapper` changes discovery metadata, but never changes dispatch. A
//! hidden root remains available to callers that already know its address;
//! this is deliberately separate from authorization and from alias rewriting.

use std::sync::Arc;

use async_trait::async_trait;
use futures::StreamExt as _;
use serde::Deserialize;

use crate::layers::{HIDE_KIND, descriptor};
use crate::*;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HideRuleSet {
    #[serde(default)]
    rules: Vec<HideRule>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HideRule {
    address: String,
}

fn parse_rules(config: &LayerConfig) -> Result<Vec<Url>> {
    let Some(value) = config.get("rules") else {
        return Ok(Vec::new());
    };
    let ConfigValue::Toml(text) = value else {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "`rules` must be a TOML table",
        ));
    };
    let parsed: HideRuleSet = toml::from_str(text).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("`rules` TOML parse error: {error}"),
        )
    })?;
    parsed
        .rules
        .into_iter()
        .map(|rule| {
            address::ConfigAddress::parse(&rule.address)
                .map(address::ConfigAddress::into_url)
                .map_err(|error| {
                    Error::new(ErrorCode::InvalidArgument, format!("`rules`: {error}"))
                })
        })
        .collect()
}

fn matches_rule(rules: &[Url], root: &Url) -> bool {
    rules
        .iter()
        .any(|rule| address::is_ancestor_or_self(rule, root))
}

fn hide_root(rules: &[Url], mut root: RootInfo) -> RootInfo {
    if matches_rule(rules, &root.root) && root.visibility != AddressVisibility::Suppressed {
        root.visible = false;
        root.visibility = AddressVisibility::Hidden;
    }
    root
}

fn hide_change(rules: &[Url], change: RootInfoChange) -> RootInfoChange {
    match change {
        RootInfoChange::Snapshot(roots) => RootInfoChange::Snapshot(
            roots
                .into_iter()
                .map(|root| hide_root(rules, root))
                .collect(),
        ),
        RootInfoChange::Added(roots) => RootInfoChange::Added(
            roots
                .into_iter()
                .map(|root| hide_root(rules, root))
                .collect(),
        ),
        RootInfoChange::Updated(roots) => RootInfoChange::Updated(
            roots
                .into_iter()
                .map(|root| hide_root(rules, root))
                .collect(),
        ),
        RootInfoChange::Removed(roots) => RootInfoChange::Removed(
            roots
                .into_iter()
                .map(|root| hide_root(rules, root))
                .collect(),
        ),
    }
}

/// Factory for the `hide` wrapper kind.
#[derive(Default)]
pub struct HideWrapperFactory;

#[async_trait]
impl WrapperFactory for HideWrapperFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = descriptor(HIDE_KIND, LayerType::Wrapper, false);
        // The one layer key. The schema has no array kind, so the field is
        // `Text` and its help gives the shape.
        descriptor.config_schema.push(config_field(
            "rules",
            "Rules",
            ConfigFieldKind::Text,
            "Hide rules: a TOML array of `{ address = \"<root>\" }` tables, each marking \
             that route hidden from ordinary discovery (default none)",
        ));
        descriptor
    }

    async fn create_wrapper(
        &self,
        name: &str,
        config: &LayerConfig,
        inner: LayerHandle,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        Ok(Arc::new(HideWrapper {
            name: name.to_string(),
            descriptor: self.descriptor(),
            inner,
            rules: parse_rules(config)?,
        }))
    }
}

struct HideWrapper {
    name: String,
    descriptor: LayerKindDescriptor,
    inner: LayerHandle,
    rules: Vec<Url>,
}

#[async_trait]
impl Layer for HideWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn root_info_for_cached(
        &self,
        address: &Url,
        extensions: &Extensions,
    ) -> Option<Result<RootInfo>> {
        Some(
            self.inner
                .root_info_for_cached(address, extensions)?
                .map(|root| hide_root(&self.rules, root)),
        )
    }

    async fn root_info_for(
        &self,
        address: &Url,
        extensions: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        Ok(hide_root(
            &self.rules,
            self.inner
                .root_info_for(address, extensions, cancel)
                .await?,
        ))
    }

    async fn list_address_roots(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        let (mut snapshot, updates) = self.inner.list_address_roots(cx, cancel).await?;
        snapshot.roots = snapshot
            .roots
            .into_iter()
            .map(|root| hide_root(&self.rules, root))
            .collect();
        let rules = self.rules.clone();
        let updates = updates.map(|stream| {
            Box::pin(stream.map(move |change| change.map(|change| hide_change(&rules, change))))
                as RootInfoUpdateStream
        });
        Ok((snapshot, updates))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_root(url: &str) -> RootInfo {
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: address::parse(url).unwrap(),
            display_name: None,
            layer_kind: "file".into(),
            connection_id: None,
            owning_target: None,
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
        }
    }

    struct FakeInner {
        roots: Vec<RootInfo>,
        stream: Vec<RootInfoChange>,
    }

    #[async_trait]
    impl Layer for FakeInner {
        fn name(&self) -> &str {
            "fake"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            use crate::layers::descriptor;
            descriptor("file", LayerType::Backend, false)
        }

        fn root_info_for_cached(
            &self,
            address: &Url,
            _cx: &Extensions,
        ) -> Option<Result<RootInfo>> {
            self.roots
                .iter()
                .find(|r| address::is_ancestor_or_self(&r.root, address))
                .cloned()
                .map(Ok)
        }

        async fn root_info_for(
            &self,
            address: &Url,
            extensions: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            self.root_info_for_cached(address, extensions)
                .unwrap_or_else(|| Err(Error::new(ErrorCode::NotFound, "not found")))
        }

        async fn list_address_roots(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            let snapshot = RootInfoSnapshot {
                roots: self.roots.clone(),
                updates: !self.stream.is_empty(),
            };
            let stream: Option<RootInfoUpdateStream> = if self.stream.is_empty() {
                None
            } else {
                Some(Box::pin(futures::stream::iter(
                    self.stream.clone().into_iter().map(Ok),
                )))
            };
            Ok((snapshot, stream))
        }
    }

    #[test]
    fn rules_are_loaded_from_the_hide_table() {
        let mut config = LayerConfig::new();
        config.insert(
            "rules".into(),
            ConfigValue::Toml("[[rules]]\naddress = \"file:///srv/assets/\"\n".into()),
        );
        let rules = parse_rules(&config).unwrap();
        assert_eq!(
            rules,
            vec![
                address::ConfigAddress::parse("file:///srv/assets/")
                    .unwrap()
                    .into_url()
            ]
        );
    }

    #[test]
    fn a_rule_address_with_a_query_or_fragment_is_a_load_error() {
        let mut config = LayerConfig::new();
        config.insert(
            "rules".into(),
            ConfigValue::Toml("[[rules]]\naddress = \"s3://b/secret/?v=1\"\n".into()),
        );
        let error = parse_rules(&config).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn a_rules_key_that_is_not_a_toml_table_is_a_load_error() {
        let mut config = LayerConfig::new();
        config.insert("rules".into(), ConfigValue::String("nope".into()));
        let error = parse_rules(&config).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[test]
    fn hiding_marks_a_root_but_does_not_remove_it() {
        let root = RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: address::parse("file:///srv/assets/").unwrap(),
            display_name: None,
            layer_kind: "file".into(),
            connection_id: None,
            owning_target: None,
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: AddressVisibility::Visible,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
        };
        let result = hide_change(
            &[address::parse("file:///srv/assets/").unwrap()],
            RootInfoChange::Added(vec![root]),
        );
        let RootInfoChange::Added(roots) = result else {
            panic!("expected an added root change")
        };
        assert_eq!(roots.len(), 1);
        assert!(!roots[0].visible);
        assert_eq!(roots[0].visibility, AddressVisibility::Hidden);
    }

    #[test]
    fn hiding_does_not_weaken_a_suppressed_root() {
        let root = RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            reads_in_place: false,
            case_insensitive: false,
            root: address::parse("file:///srv/assets/").unwrap(),
            display_name: None,
            layer_kind: "file".into(),
            connection_id: None,
            owning_target: None,
            capabilities: Capabilities::empty(),
            range_read_strategy: RangeReadStrategy::default(),
            source: RouteSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            visible: false,
            visibility: AddressVisibility::Suppressed,
            alias_state: None,
            icon: None,
            user_metadata: UserMetadata::new(),
        };
        let result = hide_change(
            &[address::parse("file:///srv/assets/").unwrap()],
            RootInfoChange::Added(vec![root]),
        );
        let RootInfoChange::Added(roots) = result else {
            panic!("expected an added root change")
        };
        assert_eq!(roots[0].visibility, AddressVisibility::Suppressed);
        assert!(!roots[0].visible);
    }

    #[test]
    fn removed_roots_are_marked_to_match_what_was_advertised() {
        let root = make_root("file:///srv/assets/");
        let result = hide_change(
            &[address::parse("file:///srv/assets/").unwrap()],
            RootInfoChange::Removed(vec![root]),
        );
        let RootInfoChange::Removed(roots) = result else {
            panic!("expected a removed root change")
        };
        assert_eq!(roots.len(), 1);
        assert!(!roots[0].visible);
        assert_eq!(roots[0].visibility, AddressVisibility::Hidden);
    }

    #[test]
    fn a_rule_with_unknown_fields_is_refused() {
        let mut config = LayerConfig::new();
        config.insert(
            "rules".into(),
            ConfigValue::Toml(
                "[[rules]]\naddress = \"file:///srv/secret/\"\nvisibility = \"suppressed\"\n"
                    .into(),
            ),
        );
        let error = parse_rules(&config).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }

    #[tokio::test]
    async fn root_info_for_marks_matching_root_hidden() {
        let rules = vec![address::parse("file:///srv/assets/").unwrap()];
        let inner = Arc::new(FakeInner {
            roots: vec![make_root("file:///srv/assets/")],
            stream: Vec::new(),
        });
        let wrapper = HideWrapper {
            name: "hide".into(),
            descriptor: HideWrapperFactory.descriptor(),
            inner: inner.clone(),
            rules,
        };
        let addr = address::parse("file:///srv/assets/").unwrap();
        let info = wrapper
            .root_info_for(&addr, &Extensions::new(), None)
            .await
            .unwrap();
        assert!(!info.visible);
        assert_eq!(info.visibility, AddressVisibility::Hidden);
    }

    #[tokio::test]
    async fn sync_root_info_matches_async_and_preserves_inner_decline() {
        let hidden = make_root("file:///srv/assets/");
        let public = make_root("file:///srv/public/");
        let wrapper = HideWrapper {
            name: "hide".into(),
            descriptor: HideWrapperFactory.descriptor(),
            rules: vec![hidden.root.clone()],
            inner: Arc::new(FakeInner {
                roots: vec![hidden, public],
                stream: Vec::new(),
            }),
        };
        let cx = Extensions::new();
        for path in [
            "file:///srv/assets/model.usd",
            "file:///srv/public/model.usd",
        ] {
            let address = address::parse(path).unwrap();
            let expected = wrapper.root_info_for(&address, &cx, None).await.unwrap();
            assert_eq!(
                wrapper
                    .root_info_for_cached(&address, &cx)
                    .unwrap()
                    .unwrap(),
                expected
            );
        }
        let missing = address::parse("file:///srv/other/model.usd").unwrap();
        assert!(wrapper.root_info_for_cached(&missing, &cx).is_none());
    }

    #[tokio::test]
    async fn list_address_roots_projects_all_change_kinds() {
        use futures::StreamExt as _;

        let target = address::parse("file:///srv/assets/").unwrap();
        let rules = vec![target.clone()];
        let inner = Arc::new(FakeInner {
            roots: vec![make_root("file:///srv/assets/")],
            stream: vec![
                RootInfoChange::Added(vec![make_root("file:///srv/assets/")]),
                RootInfoChange::Updated(vec![make_root("file:///srv/assets/")]),
                RootInfoChange::Removed(vec![make_root("file:///srv/assets/")]),
            ],
        });
        let wrapper = HideWrapper {
            name: "hide".into(),
            descriptor: HideWrapperFactory.descriptor(),
            inner,
            rules,
        };
        let (snapshot, stream) = wrapper
            .list_address_roots(&Extensions::new(), None)
            .await
            .unwrap();
        assert_eq!(snapshot.roots.len(), 1);
        assert!(!snapshot.roots[0].visible);
        assert_eq!(snapshot.roots[0].visibility, AddressVisibility::Hidden);

        let mut stream = stream.expect("stream is present");
        for expected_kind in ["Added", "Updated", "Removed"] {
            let change = stream.next().await.unwrap().unwrap();
            let roots = match change {
                RootInfoChange::Added(r) => r,
                RootInfoChange::Updated(r) => r,
                RootInfoChange::Removed(r) => r,
                RootInfoChange::Snapshot(r) => r,
            };
            assert_eq!(roots.len(), 1, "{expected_kind}");
            assert!(!roots[0].visible, "{expected_kind}");
            assert_eq!(
                roots[0].visibility,
                AddressVisibility::Hidden,
                "{expected_kind}"
            );
        }
    }
}
