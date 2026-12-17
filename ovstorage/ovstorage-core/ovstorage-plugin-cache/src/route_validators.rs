// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::cmp::Reverse;
use std::collections::BTreeMap;
use std::sync::RwLock;

use ovstorage_layer::{RootInfo, Url, node_key, node_path, node_rank, origin_only};
use ovstorage_plugin::address::{
    CaseRule, is_ancestor_or_self, is_ancestor_or_self_with, root_covers, root_relative_suffix,
};

const CAPACITY: usize = 64;
type OriginKey = (String, Option<String>, Option<u16>);

fn origin_key(url: &Url) -> OriginKey {
    (
        url.scheme().to_owned(),
        url.host_str().map(str::to_owned),
        url.port(),
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum RouteValidator {
    /// Identified by a non-strong stat; cold addresses still require validation.
    Pending,
    Strong,
}

impl RouteValidator {
    fn observe(&mut self, root: &RootInfo, evidence: Self) {
        if evidence == Self::Pending || *self == Self::Strong || *self == evidence {
            return;
        }
        *self = evidence;
        tracing::debug!(origin = %origin_only(&root.root), ?evidence, "route validator observed");
    }
}

struct RootEntry {
    root: RootInfo,
    state: RouteValidator,
    untrusted_seen: bool,
    untrusted_subtree: Option<UntrustedSubtree>,
}

impl RootEntry {
    fn observe(&mut self, evidence: RouteValidator) {
        self.untrusted_seen |= evidence != RouteValidator::Strong;
        self.state.observe(&self.root, evidence);
    }
}

/// The smallest path subtree containing a group of compacted observations.
/// Its query is unrestricted because the observations may have different pins.
struct UntrustedSubtree {
    path: String,
}

impl UntrustedSubtree {
    fn new(address: &Url) -> Self {
        Self {
            path: node_path(address).to_owned(),
        }
    }

    fn contains(&self, address: &Url) -> bool {
        let mut prefix = address.clone();
        prefix.set_path(&self.path);
        is_ancestor_or_self(&prefix, address)
    }

    fn include(&mut self, address: &Url) {
        if self.contains(address) {
            return;
        }
        // Compare encoded path segments so /weak and /weak-old share only their parent.
        let common = self
            .path
            .split('/')
            .zip(node_path(address).split('/'))
            .take_while(|(left, right)| left == right)
            .map(|(segment, _)| segment)
            .collect::<Vec<_>>()
            .join("/");
        self.path = if common.is_empty() {
            "/".into()
        } else {
            common
        };
    }
}

#[derive(Default)]
struct ValidatorEntries {
    roots: Vec<RootEntry>,
    // A result can prove strength before a stat supplies any route evidence.
    // Remember the address so discovery can associate it with a covering root.
    unidentified_strong: Vec<Url>,
    // Keep exact weak addresses across discoveries: a later root can be more
    // specific or can fold case differently from its ancestor.
    untrusted_addresses: Vec<Url>,
    // Compaction uses a subtree per known owner. Addresses without a known
    // owner share a subtree per origin, up to the origin table limit.
    unowned_overflow: BTreeMap<OriginKey, UntrustedSubtree>,
    // Further unowned origins share a path bound when the origin table fills.
    other_unowned: Option<UntrustedSubtree>,
}

impl ValidatorEntries {
    fn covering_index(&self, address: &Url) -> Option<usize> {
        self.roots
            .iter()
            .position(|entry| root_relative_suffix(address, &entry.root).is_some())
    }

    fn strong_covering_index(&self, address: &Url) -> Option<usize> {
        self.covering_index(address)
            .filter(|&i| self.roots[i].state == RouteValidator::Strong)
    }

    fn lookup(&self, address: &Url) -> Option<RouteValidator> {
        self.covering_index(address).map(|i| self.roots[i].state)
    }

    fn summarized_address(&self, address: &Url) -> bool {
        self.unowned_overflow
            .get(&origin_key(address))
            .or(self.other_unowned.as_ref())
            .is_some_and(|scope| scope.contains(address))
            || self
                .covering_index(address)
                .and_then(|i| self.roots[i].untrusted_subtree.as_ref())
                .is_some_and(|scope| scope.contains(address))
    }

    fn prior_untrusted_for(&self, root: &RootInfo) -> bool {
        let origin = origin_key(&root.root);
        let rank = node_rank(&root.root);
        // Roots are ordered by descending rank, with the earlier root winning a tie.
        let outranks_owner = |address: &Url| {
            self.covering_index(address)
                .is_none_or(|i| node_rank(&self.roots[i].root.root) < rank)
        };
        let can_claim_subtree = |scope: &UntrustedSubtree| {
            // The summary bounds the path. Use the candidate's origin, query
            // and case rule to test which part of that subtree it could own.
            let mut prefix = root.root.clone();
            prefix.set_path(&scope.path);
            let rule = CaseRule::for_root(root);
            outranks_owner(&prefix)
                && (is_ancestor_or_self_with(&prefix, &root.root, rule)
                    || is_ancestor_or_self_with(&root.root, &prefix, rule))
        };
        self.unowned_overflow
            .get(&origin)
            .or(self.other_unowned.as_ref())
            .is_some_and(can_claim_subtree)
            || self
                .untrusted_addresses
                .iter()
                .any(|address| root_covers(root, address) && outranks_owner(address))
            || self.roots.iter().any(|owner| {
                let Some(scope) = &owner.untrusted_subtree else {
                    return false;
                };
                let owner_root = &owner.root.root;
                node_rank(owner_root) < rank
                    && origin_key(owner_root) == origin
                    && owner_root
                        .query()
                        .zip(root.root.query())
                        .is_none_or(|(a, b)| a == b)
                    && can_claim_subtree(scope)
            })
    }

    fn remember_untrusted_address(&mut self, address: &Url) {
        if self.untrusted_addresses.len() == CAPACITY {
            self.compact_untrusted_addresses();
            if self.summarized_address(address) {
                return;
            }
        }
        self.untrusted_addresses.push(address.clone());
    }

    fn compact_untrusted_addresses(&mut self) {
        self.untrusted_addresses.retain(|address| {
            if let Some(owner) = self
                .roots
                .iter_mut()
                .find(|entry| root_covers(&entry.root, address))
            {
                owner
                    .untrusted_subtree
                    .get_or_insert_with(|| UntrustedSubtree::new(address))
                    .include(address);
                false
            } else {
                true
            }
        });
        if self.untrusted_addresses.len() == CAPACITY {
            let mut counts = BTreeMap::new();
            for url in &self.untrusted_addresses {
                *counts.entry(origin_key(url)).or_insert(0usize) += 1;
            }
            let (origin, _) = counts
                .into_iter()
                .max_by_key(|(_, count)| *count)
                .expect("full address table contains at least one origin");
            let track = self.unowned_overflow.len() < CAPACITY
                || self.unowned_overflow.contains_key(&origin);
            self.untrusted_addresses.retain(|url| {
                if origin_key(url) != origin {
                    return true;
                }
                if track {
                    self.unowned_overflow
                        .entry(origin.clone())
                        .or_insert_with(|| UntrustedSubtree::new(url))
                        .include(url);
                } else {
                    self.other_unowned
                        .get_or_insert_with(|| UntrustedSubtree::new(url))
                        .include(url);
                }
                false
            });
        }
    }
}

/// Take the observations attributed to this root by discovery.
fn take_covered_addresses(addresses: &mut Vec<Url>, root: &RootInfo) -> bool {
    let before = addresses.len();
    addresses.retain(|address| root_relative_suffix(address, root).is_none());
    addresses.len() < before
}

/// Remembers validator evidence in process memory because it describes the
/// running routes, which can differ across runs sharing a cache database.
/// Only routes with strong evidence and no weak-validator observations may
/// skip a cold address's stat. History survives discovery of nested roots.
/// This is independent of the per-request reads-in-place root property.
///
/// Roots rank most specific first because a nested route can report a
/// different validator strength from its parent. The root, unidentified-address
/// and origin tables each admit up to 64 entries. An origin remembered as
/// unlearnable is not retried for strength discovery in this process. Locality
/// queries remain per request. A route configured later under an unlearnable
/// origin keeps validating.
#[derive(Default)]
pub(crate) struct RouteValidators {
    entries: RwLock<ValidatorEntries>,
    unlearnable: RwLock<Vec<OriginKey>>,
}

impl RouteValidators {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn lookup(&self, address: &Url) -> Option<RouteValidator> {
        self.entries.read().unwrap().lookup(address)
    }

    pub(crate) fn only_strong_validators(&self, address: &Url) -> bool {
        let entries = self.entries.read().unwrap();
        entries
            .strong_covering_index(address)
            .is_some_and(|i| !entries.roots[i].untrusted_seen)
    }

    pub(crate) fn note_untrusted_validator(&self, address: &Url) {
        {
            let entries = self.entries.read().unwrap();
            let needs_flag = entries
                .strong_covering_index(address)
                .is_some_and(|i| !entries.roots[i].untrusted_seen);
            if !needs_flag && !self.needs_untrusted_address(&entries, address) {
                return;
            }
        }
        let mut entries = self.entries.write().unwrap();
        if let Some(i) = entries.strong_covering_index(address) {
            entries.roots[i].untrusted_seen = true;
        }
        if self.needs_untrusted_address(&entries, address) {
            entries.remember_untrusted_address(address);
        }
    }

    fn needs_untrusted_address(&self, entries: &ValidatorEntries, address: &Url) -> bool {
        entries.roots.len() < CAPACITY
            && !entries.untrusted_addresses.contains(address)
            && !entries.summarized_address(address)
            && self.can_learn_origin(address)
    }

    pub(crate) fn record(&self, root: RootInfo, observed: RouteValidator) {
        let mut entries = self.entries.write().unwrap();
        let key = node_key(&root.root);
        if let Some(entry) = entries
            .roots
            .iter_mut()
            .find(|entry| node_key(&entry.root.root) == key)
        {
            entry.observe(observed);
        } else if entries.roots.len() < CAPACITY
            && (observed == RouteValidator::Strong || self.can_learn_origin(&root.root))
        {
            let state = if take_covered_addresses(&mut entries.unidentified_strong, &root) {
                RouteValidator::Strong
            } else {
                observed
            };
            // Exact observations can also belong to a more specific future root.
            let untrusted_seen = observed != RouteValidator::Strong
                // In-flight discovery can admit a strong root after its origin stops
                // retaining exact observations.
                || !self.can_learn_origin(&root.root)
                || entries.prior_untrusted_for(&root);
            entries.roots.push(RootEntry {
                root,
                state,
                untrusted_seen,
                untrusted_subtree: None,
            });
            entries
                .roots
                .sort_by_key(|entry| Reverse(node_rank(&entry.root.root)));
        }
    }

    pub(crate) fn mark_strong(&self, address: &Url) {
        self.observe(address, RouteValidator::Strong);
    }

    /// A result alone cannot identify its owner. Remember its strength on a
    /// cold address, or return the covering state so the caller can resolve
    /// a possible child of a pending or untrusted root.
    pub(crate) fn remember_strong_if_unidentified(&self, address: &Url) -> Option<RouteValidator> {
        if let Some(state) = self.lookup(address) {
            return Some(state);
        }
        // Discovery can add a covering root while we acquire the write lock.
        let mut entries = self.entries.write().unwrap();
        let state = entries.lookup(address);
        if state.is_none() {
            self.remember_unidentified_strong(&mut entries, address);
        }
        state
    }

    pub(crate) fn observe(&self, address: &Url, evidence: RouteValidator) {
        // Known strong routes and unlearnable origins stay on shared read
        // locks during ordinary validation.
        match self.lookup(address) {
            None if evidence != RouteValidator::Strong || !self.can_learn_origin(address) => return,
            Some(RouteValidator::Strong) => {
                if evidence != RouteValidator::Strong {
                    self.note_untrusted_validator(address);
                }
                return;
            }
            Some(state) if state == evidence => return,
            _ => {}
        }
        let mut entries = self.entries.write().unwrap();
        if let Some(i) = entries.covering_index(address) {
            entries.roots[i].observe(evidence);
        } else if evidence == RouteValidator::Strong {
            self.remember_unidentified_strong(&mut entries, address);
        }
    }

    fn remember_unidentified_strong(&self, entries: &mut ValidatorEntries, address: &Url) {
        if entries.roots.len() < CAPACITY
            && !entries.unidentified_strong.contains(address)
            && self.can_learn_origin(address)
        {
            if entries.unidentified_strong.len() < CAPACITY {
                entries.unidentified_strong.push(address.clone());
            } else {
                // We cannot tie this proof to a root. Keep unknown routes at
                // this origin validating even if a sibling's lookup is in flight.
                self.mark_origin_unlearnable(entries, address);
            }
        }
    }

    pub(crate) fn should_learn(&self, address: &Url) -> bool {
        // At capacity we may be missing an identification or an earlier strong
        // address. Keep new routes validating in either case.
        let entries = self.entries.read().unwrap();
        if entries.roots.len() == CAPACITY || entries.covering_index(address).is_some() {
            return false;
        }
        self.can_learn_origin(address)
    }

    fn can_learn_origin(&self, address: &Url) -> bool {
        let origins = self.unlearnable.read().unwrap();
        origins.len() < CAPACITY && !origins.contains(&origin_key(address))
    }

    pub(crate) fn record_unlearnable(&self, address: &Url) {
        self.mark_origin_unlearnable(&mut self.entries.write().unwrap(), address);
    }

    fn mark_origin_unlearnable(&self, entries: &mut ValidatorEntries, address: &Url) {
        let key = origin_key(address);
        let mut origins = self.unlearnable.write().unwrap();
        if origins.len() < CAPACITY && !origins.contains(&key) {
            entries
                .untrusted_addresses
                .retain(|url| origin_key(url) != key);
            origins.push(key);
            if origins.len() == CAPACITY {
                entries.untrusted_addresses.clear();
            }
            tracing::debug!(origin = %origin_only(address), "route origin cannot be identified");
        }
    }
}

#[cfg(test)]
mod tests {
    use ovstorage_layer::{Capabilities, ConfigLayer, RouteSource};

    use super::RouteValidator::{Pending, Strong};
    use super::*;

    fn url(address: &str) -> Url {
        Url::parse(address).unwrap()
    }

    fn root(address: &str) -> RootInfo {
        RootInfo {
            root: url(address),
            reads_in_place: false,
            case_insensitive: false,
            display_name: None,
            layer_kind: "test".into(),
            connection_id: None,
            owning_target: None,
            capabilities: Capabilities::empty(),
            range_read_strategy: Default::default(),
            source: RouteSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: Default::default(),
            alias_state: None,
            icon: None,
            user_metadata: Default::default(),
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
        }
    }

    #[test]
    fn identifying_weak_stat_counts_after_upgrade_to_strong() {
        let routes = RouteValidators::new();
        let address = url("test://bucket/object");
        routes.record(root("test://bucket/"), RouteValidator::Pending);
        assert!(!routes.only_strong_validators(&address));
        routes.mark_strong(&address);
        assert_eq!(routes.lookup(&address), Some(Strong));
        assert!(!routes.only_strong_validators(&address));
    }

    #[test]
    fn remembered_strong_address_preserves_the_identifying_weak_stat() {
        let routes = RouteValidators::new();
        let address = url("test://bucket/object");
        routes.mark_strong(&address);
        routes.record(root("test://bucket/"), RouteValidator::Pending);
        assert_eq!(routes.lookup(&address), Some(Strong));
        assert!(!routes.only_strong_validators(&address));
    }

    #[test]
    fn untrusted_note_flags_only_the_most_specific_root() {
        let routes = RouteValidators::new();
        routes.record(root("test:///x"), Strong);
        routes.record(root("test:///x/nested"), Strong);
        let address = url("test:///x/nested/object");
        let sibling = url("test:///x/nested/sibling");
        assert!(routes.only_strong_validators(&address));
        routes.note_untrusted_validator(&address);
        routes.record(root("test:///x/nested"), Strong);
        assert_eq!(routes.lookup(&sibling), Some(Strong));
        assert!(!routes.only_strong_validators(&sibling));
        assert!(routes.only_strong_validators(&url("test:///x/sibling")));
    }

    #[test]
    fn recording_an_existing_strong_root_keeps_untrusted_evidence() {
        let routes = RouteValidators::new();
        let address = url("test://bucket/object");
        routes.record(root("test://bucket/"), Strong);
        routes.record(root("test://bucket/"), RouteValidator::Pending);
        assert_eq!(routes.lookup(&address), Some(Strong));
        assert!(!routes.only_strong_validators(&address));
    }

    #[test]
    fn discovery_assigns_untrusted_notes_to_the_covering_root() {
        let routes = RouteValidators::new();
        routes.note_untrusted_validator(&url("test://bucket/Models/a"));
        routes.record(root("test://bucket/models-old"), Strong);
        assert!(routes.only_strong_validators(&url("test://bucket/models-old/b")));

        let mut owner = root("test://bucket/models/");
        owner.case_insensitive = true;
        routes.record(owner, Strong);
        let sibling = url("test://bucket/MODELS/b");
        assert_eq!(routes.lookup(&sibling), Some(Strong));
        assert!(!routes.only_strong_validators(&sibling));
    }

    #[test]
    fn non_strong_parent_discovery_preserves_weak_evidence_for_a_nested_strong_child() {
        let routes = RouteValidators::new();
        routes.note_untrusted_validator(&url("test:///child/a"));
        routes.record(root("test:///"), Pending);
        routes.record(root("test:///child/"), Strong);
        let cold = url("test:///child/c");
        assert_eq!(routes.lookup(&cold), Some(Strong));
        assert!(!routes.only_strong_validators(&cold));
    }

    #[test]
    fn a_weak_note_under_a_known_non_strong_parent_applies_to_its_child() {
        let routes = RouteValidators::new();
        routes.record(root("test:///"), Pending);
        routes.note_untrusted_validator(&url("test:///child/a"));
        routes.record(root("test:///child/"), Strong);
        let cold = url("test:///child/c");
        assert_eq!(routes.lookup(&cold), Some(Strong));
        assert!(!routes.only_strong_validators(&cold));
        routes.record(root("test:///other/"), Strong);
        assert!(routes.only_strong_validators(&url("test:///other/c")));
    }

    #[test]
    fn a_strong_ancestor_leaves_nested_evidence_with_the_more_specific_route() {
        let routes = RouteValidators::new();
        routes.record(root("test:///team/"), Pending);
        routes.note_untrusted_validator(&url("test:///team/models/a"));
        routes.record(root("test:///"), Strong);
        assert!(routes.only_strong_validators(&url("test:///other")));
        routes.record(root("test:///team/models/"), Strong);
        let cold = url("test:///team/models/c");
        assert_eq!(routes.lookup(&cold), Some(Strong));
        assert!(!routes.only_strong_validators(&cold));
    }

    #[test]
    fn a_case_folding_child_inherits_weak_history_from_a_case_sensitive_parent() {
        for parent_first in [false, true] {
            let routes = RouteValidators::new();
            if parent_first {
                routes.record(root("test:///Models/"), Strong);
            }
            routes.note_untrusted_validator(&url("test:///Models/Child/a"));
            if !parent_first {
                routes.record(root("test:///Models/"), Strong);
            }
            // This spelling can discover a child outside the parent's case-sensitive match.
            assert!(routes.should_learn(&url("test:///models/child/b")));
            let mut child = root("test:///Models/Child/");
            child.case_insensitive = true;
            routes.record(child, Strong);
            assert!(!routes.only_strong_validators(&url("test:///models/child/c")));
        }
    }

    #[test]
    fn a_compacted_weak_subtree_leaves_disjoint_mounts_eligible() {
        for cover in ["test://bucket/weak/", "test://bucket/"] {
            let routes = RouteValidators::new();
            routes.record(root(cover), Pending);
            for i in 0..=CAPACITY {
                routes.note_untrusted_validator(&url(&format!("test://bucket/weak/object-{i}")));
            }
            routes.record(root("test://bucket/models/"), Strong);
            assert!(routes.only_strong_validators(&url("test://bucket/models/x")));

            // The compacted observations still count if a nested route owns one of them.
            routes.record(root("test://bucket/weak/object-0"), Strong);
            assert!(!routes.only_strong_validators(&url("test://bucket/weak/object-0/x")));
        }
    }

    #[test]
    fn overflowing_unowned_notes_preserve_discovery_and_disable_skips_on_affected_paths() {
        let routes = RouteValidators::new();
        for i in 0..CAPACITY {
            let address = url(&format!("test://bucket/weak/object-{i}"));
            routes.note_untrusted_validator(&address);
        }
        let overflow = url("test://bucket/mixed/a");
        routes.note_untrusted_validator(&overflow);
        assert!(routes.should_learn(&overflow));
        routes.record(root("test://bucket/mixed/"), Strong);
        assert_eq!(routes.lookup(&overflow), Some(Strong));
        assert!(!routes.only_strong_validators(&overflow));
        routes.record(root("test://bucket/models/"), Strong);
        assert!(routes.only_strong_validators(&url("test://bucket/models/x")));
        routes.record(root("test://clean/"), Strong);
        assert!(routes.only_strong_validators(&url("test://clean/a")));

        let weak = url("test://bucket/weak/object-0");
        assert!(routes.should_learn(&weak));
        routes.record(root("test://bucket/weak/"), Pending);
        assert_eq!(routes.lookup(&weak), Some(Pending));
        routes.record(root("test://bucket/weak/"), Strong);
        assert_eq!(routes.lookup(&weak), Some(Strong));
        assert!(!routes.only_strong_validators(&weak));
    }

    #[test]
    fn the_unowned_origin_limit_preserves_disjoint_paths() {
        let routes = RouteValidators::new();
        for origin in 0..=CAPACITY {
            for i in 0..=CAPACITY {
                routes.note_untrusted_validator(&url(&format!("test://host-{origin}/weak/{i}")));
            }
        }
        let host = format!("test://host-{CAPACITY}");
        routes.record(root(&format!("{host}/models/")), Strong);
        assert!(routes.only_strong_validators(&url(&format!("{host}/models/x"))));
        routes.record(root(&format!("{host}/weak/")), Strong);
        assert!(!routes.only_strong_validators(&url(&format!("{host}/weak/x"))));
        routes.record(root("test://elsewhere/models/"), Strong);
        assert!(routes.only_strong_validators(&url("test://elsewhere/models/x")));
    }

    #[test]
    fn address_table_overflow_preserves_exact_evidence_at_a_new_origin() {
        let routes = RouteValidators::new();
        for i in 0..CAPACITY {
            routes.note_untrusted_validator(&url(&format!("test://busy/object-{i}")));
        }
        routes.note_untrusted_validator(&url("test://new/weak/a"));

        routes.record(root("test://new/clean/"), Strong);
        assert!(routes.only_strong_validators(&url("test://new/clean/b")));
        routes.record(root("test://new/weak/"), Strong);
        assert!(!routes.only_strong_validators(&url("test://new/weak/b")));
        routes.record(root("test://busy/"), Strong);
        assert!(!routes.only_strong_validators(&url("test://busy/sibling")));
    }

    #[test]
    fn most_specific_root_handles_lookups_and_upgrades() {
        let routes = RouteValidators::new();
        routes.record(root("test:///x"), Pending);
        routes.record(root("test:///x/nested"), Pending);
        let address = url("test:///x/nested/object");
        routes.mark_strong(&address);
        assert_eq!(routes.lookup(&address), Some(Strong));
        assert_eq!(routes.lookup(&url("test:///x/sibling")), Some(Pending));
        assert!(!routes.should_learn(&address));
    }

    #[test]
    fn slash_spellings_share_one_sticky_state() {
        let routes = RouteValidators::new();
        routes.record(root("test:///x"), Pending);
        routes.record(root("test:///x/"), Strong);
        routes.record(root("test:///x"), Pending);
        assert_eq!(routes.lookup(&url("test:///x/object")), Some(Strong));
        assert_eq!(routes.entries.read().unwrap().roots.len(), 1);
    }

    #[test]
    fn lookup_honors_case_insensitive_root() {
        let routes = RouteValidators::new();
        let mut info = root("test:///Mixed");
        info.case_insensitive = true;
        routes.record(info, Pending);
        assert_eq!(routes.lookup(&url("test:///MIXED/object")), Some(Pending));
    }

    #[test]
    fn full_table_refuses_new_roots_and_upgrades_known_roots() {
        let routes = RouteValidators::new();
        for i in 0..CAPACITY {
            routes.record(root(&format!("test:///root-{i}")), Pending);
        }
        routes.record(root("test:///extra"), Strong);
        routes.record(root("test:///root-0"), Strong);
        assert_eq!(routes.lookup(&url("test:///extra/object")), None);
        assert_eq!(routes.lookup(&url("test:///root-0/object")), Some(Strong));
        assert_eq!(routes.lookup(&url("test:///root-1/object")), Some(Pending));
    }

    #[test]
    fn an_uncovered_strong_address_promotes_its_root_when_identified() {
        let routes = RouteValidators::new();
        routes.record(root("test:///x"), Pending);
        let outside = url("test:///xy/object");
        routes.mark_strong(&outside);
        assert_eq!(routes.lookup(&outside), None);
        assert!(routes.should_learn(&outside));
        assert_eq!(routes.lookup(&url("test:///x")), Some(Pending));
        routes.record(root("test:///xy"), Pending);
        assert_eq!(routes.lookup(&outside), Some(Strong));
        assert!(
            routes
                .entries
                .read()
                .unwrap()
                .unidentified_strong
                .is_empty()
        );
    }

    #[test]
    fn overflowing_strong_addresses_keep_their_origin_validating() {
        let routes = RouteValidators::new();
        for i in 0..CAPACITY {
            routes.mark_strong(&url(&format!("test://a/object-{i}")));
        }
        let overflow = url("test://b/object");
        routes.mark_strong(&overflow);
        assert_eq!(
            routes.entries.read().unwrap().unidentified_strong.len(),
            CAPACITY
        );
        assert!(!routes.should_learn(&overflow));
        // An in-flight discovery can finish after the overflow.
        routes.record(root("test://b/"), Pending);
        assert_ne!(routes.lookup(&overflow), Some(Pending));
        routes.record(root("test://a/"), Pending);
        assert_eq!(routes.lookup(&url("test://a/object-0")), Some(Strong));
        assert!(routes.should_learn(&url("test://c/object")));
    }

    #[test]
    fn unlearnable_origin_skips_siblings_and_allows_known_roots() {
        let routes = RouteValidators::new();
        let first = url("test://bucket:80/a");
        routes.note_untrusted_validator(&first);
        routes.record_unlearnable(&first);
        let sibling = url("test://bucket:80/b/object");
        routes.note_untrusted_validator(&sibling);
        assert!(
            routes
                .entries
                .read()
                .unwrap()
                .untrusted_addresses
                .is_empty()
        );
        assert!(!routes.should_learn(&sibling));
        assert!(routes.should_learn(&url("test://other:80/b")));
        assert!(routes.should_learn(&url("test://bucket:81/b")));
        assert!(routes.should_learn(&url("other://bucket:80/b")));
        routes.record(root("test://bucket:80/b"), Strong);
        assert_eq!(routes.lookup(&sibling), Some(Strong));
        assert!(!routes.only_strong_validators(&sibling));
    }

    #[test]
    fn unlearnable_origin_table_is_bounded_and_idempotent() {
        let routes = RouteValidators::new();
        for i in 0..CAPACITY {
            let address = url(&format!("test://bucket-{i}/a"));
            routes.record_unlearnable(&address);
            routes.record_unlearnable(&address);
            assert_eq!(routes.unlearnable.read().unwrap().len(), i + 1);
            assert!(!routes.should_learn(&address));
        }
        let extra = url("test://extra/a");
        routes.record_unlearnable(&extra);
        let origins = routes.unlearnable.read().unwrap();
        assert_eq!(origins.len(), CAPACITY);
        assert!(!origins.contains(&origin_key(&extra)));
        drop(origins);
        assert!(!routes.should_learn(&extra));
        assert!(!routes.should_learn(&url("test://bucket-0/b")));
    }
}
