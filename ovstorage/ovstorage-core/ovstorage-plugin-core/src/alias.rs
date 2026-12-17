// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Address-prefix alias transformation.
//!
//! The alias wrapper rewrites caller-facing `from` prefixes to physical `to`
//! prefixes, resolves bounded chains, and projects address-bearing responses
//! back through the applied hops. It owns credentialless runtime connections
//! with the single schema `{ from, to }`.
//!
//! Route presentation belongs to the `hide` wrapper. Refusing caller-named
//! addresses belongs to authorization policy. Alias therefore neither changes
//! root visibility nor rejects an address because of visibility metadata.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, Weak};

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage_layer::ordered::{Deferred, Sequenced};
use ovstorage_layer::origin_only;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::broadcast;
use tokio_stream::wrappers::BroadcastStream;

use crate::layers::{ALIAS_KIND, descriptor};
use crate::routing::fresh_id;
use crate::*;

// ---------------------------------------------------------------------------
// Shared config parsing + rewrite helpers
// ---------------------------------------------------------------------------

/// The `aliases` config value: an array of `{ from, to }` rewrite rules.
///
/// Canonical operator TOML authors the array under the config key itself —
/// `[[ovstorage.layers.<name>.aliases]] from=… to=…` — which
/// `config_value_from_toml` marshals
/// into a `ConfigValue::Toml` whose top-level array is named `aliases`. The
/// legacy inline spelling (`[[rule]]`, used by hand-built `ConfigValue`
/// fragments and older tests) stays accepted through `#[serde(alias)]`.
#[derive(Serialize, Deserialize)]
struct PrefixRuleSet {
    #[serde(default, alias = "rule")]
    aliases: Vec<PrefixRule>,
}

#[derive(Serialize, Deserialize)]
struct PrefixRule {
    from: String,
    to: String,
}

/// Parse `(from, to)` URL-prefix rules from a TOML `LayerConfig` fragment.
/// Absent key ⇒ no rules.
fn parse_prefix_rules(config: &LayerConfig, key: &str) -> Result<Vec<(Url, Url)>> {
    let Some(value) = config.get(key) else {
        return Ok(Vec::new());
    };
    let ConfigValue::Toml(text) = value else {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("`{key}` must be a TOML table"),
        ));
    };
    let parsed: PrefixRuleSet = toml::from_str(text).map_err(|error| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("`{key}` TOML parse error: {error}"),
        )
    })?;
    parsed
        .aliases
        .into_iter()
        .map(|rule| {
            Ok((
                address::ConfigAddress::scope(&rule.from)?.into_url(),
                address::ConfigAddress::parse(&rule.to)?.into_url(),
            ))
        })
        .collect()
}

fn parse_url(text: &str, key: &str) -> Result<Url> {
    // The string boundary is where a config address is refused for carrying a
    // component nothing here reads: an alias rule is matched on scheme,
    // authority and path, and a fragment never leaves the
    // client at all. [`address::refused_config_component`] is the one predicate
    // every config loader in the workspace shares.
    //
    // **It has to run here rather than in the validators below, and only for
    // the fragment is that a difference that matters.** `address::parse`
    // strips a fragment on the way through `canonicalize`, so a validator
    // holding a `Url` has nothing left to inspect — a post-parse fragment check
    // is a guard that cannot execute. The query refusals in
    // [`validate_alias_rules`] stays, and is not a second copy of this one: it
    // covers `AliasWrapperFactory::with_rules`,
    // which takes `Url` values a caller built programmatically and for which no
    // string ever existed.
    //
    // The raw text is not echoed. A query is exactly where a signature or an
    // API key lives, and this message is a startup failure that reaches a log.
    // Parse rule prefixes with the crate's `address::parse` (not bare
    // `Url::parse`) so config prefixes normalize identically to incoming
    // addresses (e.g. authority-with-empty-path → trailing `/`), keeping the
    // string-based prefix matching consistent.
    // The raw text is not echoed here either, and for a reason the query
    // refusal above does not cover. `address::parse` refuses an authority-less
    // URL and withholds the opaque payload on purpose: everything after the
    // scheme is one opaque string with the userinfo inside it, and `Error`'s
    // redactor only recognizes URL-shaped tokens, so it cannot normalize it.
    // Interpolating `text` around that error puts the payload back and defeats
    // the redaction one level down. The config key is the handle that is
    // always safe, and the inner message is already safe to forward.
    address::ConfigAddress::parse(text)
        .map(address::ConfigAddress::into_url)
        .map_err(|error| Error::new(ErrorCode::InvalidArgument, format!("`{key}`: {error}")))
}

/// A fixed hop cap bounds alias-chain resolution. A constant,
/// not a knob: eight hops is far beyond any sane composition, and a knob
/// would make chain validity deployment-dependent.
pub(crate) const MAX_ALIAS_HOPS: usize = 8;

/// How long a root-change notification waits for the inner layer's
/// `list_address_roots` before degrading to a resync nudge.
///
/// Nothing user-facing waits on this — the mutation returned long ago — so the
/// bound exists only to keep one unresponsive inner layer from parking its
/// ticket in the deferred turn order and holding every later alias
/// notification behind it for the wrapper's lifetime. Generous enough that a
/// merely slow remote backend still produces its precise delta rather than a
/// nudge.
const INNER_ROOT_REQUERY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// How long derived-alias generation waits for the inner layer's
/// `list_connections` before degrading to "no known inner owners".
///
/// Unlike [`INNER_ROOT_REQUERY_TIMEOUT`], a caller IS waiting on this one. The
/// scan runs after a delegated registration has already committed, so an inner
/// layer that never answers would hold a connection that exists hostage to an
/// optional convenience — and return no result to a caller whose registration
/// took effect, prompting a retry of an operation that succeeded. Tighter than
/// the root re-query for exactly that reason: the cost of expiring is the same
/// degradation an outright scan failure already takes.
const INNER_CONNECTION_SCAN_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// How specific a scope is — the ONE currency the alias chain compares.
///
/// A newtype with a single constructor, because selection and termination
/// previously ranked on different scales and nothing made that visible.
/// `longest_matching_rule` moved to `address::node_rank` while `walk_chain`
/// still compared `as_str().len()`, so an inner root published as
/// `omniverse://h/team` lost to an alias `from = omniverse://h/team/`: the two
/// name one node, the real route should have interrupted the chain, and
/// `17 >= 18` is false — so the alias applied and the request was rewritten
/// away from the backend that owns it. Reversing the two slash spellings
/// reversed the outcome.
///
/// Byte length cannot be constructed here, so the two cannot drift again.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Specificity((usize, bool));

impl Specificity {
    fn of(url: &Url) -> Self {
        Self(address::node_rank(url))
    }
}

/// The longest-prefix rule matching `addr`, if any.
fn longest_matching_rule<'r>(rules: &'r [(Url, Url)], addr: &Url) -> Option<(&'r Url, &'r Url)> {
    rules
        .iter()
        .filter(|(from, _)| address::is_ancestor_or_self(from, addr))
        .max_by_key(|(from, _)| Specificity::of(from))
        .map(|(from, to)| (from, to))
}

/// The bounded alias-chain walk — THE definition of chain resolution, shared
/// by dispatch ([`AliasWrapper::resolve`]), advertisement ([`chain_terminal`]),
/// and eager validation ([`validate_alias_rules`]) so the specificity/cap
/// rules cannot drift between them. From `start`, the longest matching rule
/// applies per hop only when it is strictly more specific than the real root
/// covering the current address — `root_rank_for` answers with the covering
/// root's [`Specificity`] (`None` when nothing covers it; validation passes
/// `|_| None` because rule-set validity must not depend on live roots) — the
/// specificity rule applied per hop, guarded by [`MAX_ALIAS_HOPS`] and a
/// seen-set. A breach is `AliasChainTooLong`.
///
/// The callback answers in [`Specificity`] rather than a byte length so
/// termination cannot rank on a different scale from the selection above it.
fn walk_chain(
    rules: &[(Url, Url)],
    start: &Url,
    mut root_rank_for: impl FnMut(&Url) -> Option<Specificity>,
) -> Result<ResolvedAddress> {
    walk_chain_if_ready(rules, start, |addr| Some(root_rank_for(addr)))
        .expect("the root rank callback always answers")
}

fn walk_chain_if_ready(
    rules: &[(Url, Url)],
    start: &Url,
    mut root_rank_for: impl FnMut(&Url) -> Option<Option<Specificity>>,
) -> Option<Result<ResolvedAddress>> {
    let mut current = start.clone();
    let mut hops: Vec<(Url, Url)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    while let Some((from, to)) = longest_matching_rule(rules, &current) {
        if let Some(root_rank) = root_rank_for(&current)?
            && root_rank >= Specificity::of(from)
        {
            break;
        }
        // Both chain diagnostics render `RedactedUrl`. `start` here is a
        // caller's dispatch address, so its query is caller-controlled and
        // `Error`'s redactor scrubs only the provider parameter names it
        // knows. The scheme, authority and path are what identify the chain.
        if hops.len() == MAX_ALIAS_HOPS {
            return Some(Err(Error::new(
                ErrorCode::AliasChainTooLong,
                format!(
                    "alias chain from `{}` exceeds the {MAX_ALIAS_HOPS}-hop cap",
                    RedactedUrl(start)
                ),
            )));
        }
        if !seen.insert(current.as_str().to_string()) {
            return Some(Err(Error::new(
                ErrorCode::AliasChainTooLong,
                format!("alias chain from `{}` cycles", RedactedUrl(start)),
            )));
        }
        let (from, to) = (from.clone(), to.clone());
        current = match address::replace_prefix(&current, &from, &to) {
            Ok(next) => next,
            Err(error) => return Some(Err(error)),
        };
        hops.push((from, to));
    }
    Some(Ok(ResolvedAddress {
        address: current,
        hops,
        // Filled by `AliasWrapper::resolve` from the same rule snapshot; the
        // shared walk works over bare `(from, to)` pairs and has no source.
        first_hop_source: None,
        first_hop_derived: false,
    }))
}

/// Discover new walk starts under a just-pushed candidate: every alias root
/// the candidate covers is enqueued (with the candidate's query restored), so
/// a broad sweep reaches target namespaces that neither the caller prefix nor
/// the first rewrite output matches directly.
fn enqueue_invalidation_starts(
    pairs: &[(Url, Url)],
    candidate: &Url,
    starts: &mut VecDeque<Url>,
    seen_starts: &mut HashSet<String>,
) {
    // Root DISCOVERY strips the candidate's query: `is_ancestor_or_self`
    // matches a pinned query only by exact equality and rule roots are
    // query-free (`validate_alias_rules` refuses a query on either side), so
    // a candidate carrying a selector would reject every rule root nested
    // beneath it — while dispatch for the candidate's descendants matches
    // those same roots (`walk_chain` reads the query-free `from` against the
    // queried address) and `replace_prefix` carries the selector through the
    // hop. Each discovered root is enqueued with the candidate's query
    // restored, so the chain walked from it — and every candidate it emits —
    // keeps the selector the caller swept.
    let mut selector = candidate.clone();
    selector.set_query(None);
    for (from, _) in pairs {
        if !address::is_ancestor_or_self(&selector, from) {
            continue;
        }
        let mut start = from.clone();
        start.set_query(candidate.query());
        if seen_starts.insert(start.as_str().to_string()) {
            starts.push_back(start);
        }
    }
}

fn push_invalidation_candidate(
    pairs: &[(Url, Url)],
    candidate: Url,
    candidates: &mut Vec<Url>,
    seen_candidates: &mut HashSet<String>,
    starts: &mut VecDeque<Url>,
    seen_starts: &mut HashSet<String>,
) {
    if seen_candidates.insert(candidate.as_str().to_string()) {
        enqueue_invalidation_starts(pairs, &candidate, starts, seen_starts);
        candidates.push(candidate);
    }
}

/// Every address a cache below an alias wrapper could be holding entries under
/// for the caller-space subtree `prefix`, in the order they are forwarded.
///
/// Dispatch can stop at any hop when the inner graph has a real root at least
/// as specific as the next alias rule, and the invalidation hook is
/// synchronous, so it cannot make dispatch's async root probe. Every possible
/// terminal is forwarded instead: the raw prefix (the hop-0 stop), then each
/// hop's output. Starting at every alias root under each candidate also lets a
/// broad sweep reach target namespaces that neither the caller prefix nor the
/// first rewrite output matches directly.
///
/// Forwarding a CREDENTIAL-FREE candidate the layer below does not own is
/// harmless — a `Router` discards one that intersects no child route, logging
/// it at `debug` precisely because this fan-out makes a no-match the normal
/// case rather than a misconfiguration (see
/// `Router::invalidate_cached_metadata_subtree`). A credential-bearing prefix
/// gets no such grace: a terminal is speculative here, so its signed spelling
/// could land on a child dispatch never selects for it — the disclosure the
/// Router's own credential gate exists to withhold — and only the raw prefix,
/// whose delivery the layer below gates itself, keeps the query. Every
/// derived candidate walks and is forwarded query-free instead. The sweep
/// loses nothing: the metadata cache reads a query-free prefix as covering
/// every query spelling under the node (its `is_under_prefix` pins only a
/// prefix that carries one), the same way it matches with userinfo stripped.
///
/// A chain that fails to resolve contributes nothing beyond the raw prefix,
/// which is always the first candidate: a rewrite failure degrades to the
/// `Layer::invalidate_cached_metadata_subtree` default (forward the caller's prefix
/// unchanged) rather than to no invalidation at all.
fn invalidation_candidates(pairs: &[(Url, Url)], prefix: &Url) -> Vec<Url> {
    let mut candidates = Vec::new();
    let mut seen_candidates = HashSet::new();
    // An unrecognized query authenticates itself (`generated_rule_may_answer`
    // is the shared classifier); a carried selector (`versionId`, …) is not a
    // credential and keeps riding the walk.
    let mut walk_root = prefix.clone();
    if !ovstorage_layer::generated_rule_may_answer(prefix) {
        // The raw prefix is delivered with its query intact but seeds no
        // starts of its own: starts inherit the seeding candidate's query,
        // and every candidate derived from a signed one must be query-free.
        seen_candidates.insert(prefix.as_str().to_string());
        candidates.push(prefix.clone());
        walk_root.set_query(None);
    }
    let mut starts = VecDeque::from([walk_root.clone()]);
    let mut seen_starts = HashSet::from([walk_root.as_str().to_string()]);
    push_invalidation_candidate(
        pairs,
        walk_root,
        &mut candidates,
        &mut seen_candidates,
        &mut starts,
        &mut seen_starts,
    );

    while let Some(start) = starts.pop_front() {
        match walk_chain(pairs, &start, |_| None) {
            Ok(resolved) => {
                let mut candidate = start;
                for (from, to) in &resolved.hops {
                    // `walk_chain` already applied these exact hops
                    // successfully to this starting address.
                    candidate = address::replace_prefix(&candidate, from, to)
                        .expect("validated alias hop must replay");
                    push_invalidation_candidate(
                        pairs,
                        candidate.clone(),
                        &mut candidates,
                        &mut seen_candidates,
                        &mut starts,
                        &mut seen_starts,
                    );
                }
            }
            // `start` here can be a derived rule's `from`, whose PATH can be
            // a secret (see `a_derived_scope_is_named_by_origin_only_...`),
            // so the scope rule applies: `origin_only`, not `RedactedUrl`.
            // The chain message renders `RedactedUrl(start)` too, so only the
            // code is logged; both errors share it, and the message text plus
            // origin locate the failing chain.
            Err(error) => tracing::warn!(
                code = ?error.code(),
                prefix = %origin_only(&start),
                "alias cache invalidation rewrite failed"
            ),
        }
    }
    candidates
}

#[cfg(test)]
mod invalidation_candidate_tests {
    use super::*;

    fn url(value: &str) -> Url {
        Url::parse(value).unwrap()
    }

    /// The raw prefix leads, then each hop's output: dispatch may stop at any
    /// of them, so a cache below the alias may be holding entries under any.
    #[test]
    fn candidates_lead_with_the_raw_prefix_and_follow_the_chain() {
        let pairs = vec![(url("a:///"), url("b:///")), (url("b:///"), url("c:///"))];

        let candidates = invalidation_candidates(&pairs, &url("a:///x/"));

        assert_eq!(
            candidates.iter().map(Url::as_str).collect::<Vec<_>>(),
            ["a:///x/", "b:///x/", "c:///x/"]
        );
    }

    /// A broad caller sweep follows alias roots discovered under intermediate
    /// targets, matching data dispatch for `a:///x/...`.
    #[test]
    fn candidates_walk_alias_roots_under_intermediate_targets() {
        let pairs = vec![(url("a:///"), url("b:///")), (url("b:///x/"), url("c:///"))];

        let candidates = invalidation_candidates(&pairs, &url("a:///"));

        assert_eq!(
            candidates.iter().map(Url::as_str).collect::<Vec<_>>(),
            ["a:///", "b:///", "c:///"]
        );
    }

    /// A carried version selector pins its query, so discovering nested rule
    /// roots against the queried candidate itself would reject the query-free
    /// `b:///x/` and never start the second hop — while dispatch for
    /// `a:///x/file?versionId=7` follows both hops and leaves
    /// `c:///file?versionId=7` cached. Discovery compares query-free; the
    /// discovered start carries the selector, so the final-namespace
    /// candidate keeps it.
    #[test]
    fn a_carried_selector_reaches_alias_roots_under_intermediate_targets() {
        let pairs = vec![(url("a:///"), url("b:///")), (url("b:///x/"), url("c:///"))];

        let candidates = invalidation_candidates(&pairs, &url("a:///?versionId=7"));

        assert_eq!(
            candidates.iter().map(Url::as_str).collect::<Vec<_>>(),
            [
                "a:///?versionId=7",
                "b:///?versionId=7",
                "c:///?versionId=7"
            ],
            "the second hop must be walked and its output must keep the selector"
        );
    }

    /// A credential query rides only the raw prefix, whose delivery the layer
    /// below gates itself. Every derived terminal is speculative — dispatch
    /// may stop before it — so forwarding it signed would hand the signature
    /// to a child dispatch never selects; the query-free spelling clears
    /// every query spelling under the node instead.
    #[test]
    fn a_credential_prefix_keeps_its_query_only_on_the_raw_candidate() {
        let pairs = vec![(url("a:///"), url("b:///")), (url("b:///"), url("c:///"))];

        let candidates = invalidation_candidates(&pairs, &url("a:///x?X-Amz-Signature=deadbeef"));

        assert_eq!(
            candidates.iter().map(Url::as_str).collect::<Vec<_>>(),
            [
                "a:///x?X-Amz-Signature=deadbeef",
                "a:///x",
                "b:///x",
                "c:///x"
            ],
            "derived candidates must walk and forward without the credential"
        );
    }

    /// A chain that will not resolve — here a cycle, which `add_connection`
    /// and the factory both refuse, so only concurrent rule removal can
    /// present one to this synchronous hook — still delivers the caller's own
    /// prefix, which is what `Layer::invalidate_cached_metadata_subtree`'s
    /// default forwards. Dropping it instead would turn a caller's sweep into
    /// a silent no-op for the whole subtree.
    #[test]
    fn an_unresolvable_chain_still_delivers_the_raw_prefix() {
        let pairs = vec![(url("a:///"), url("b:///")), (url("b:///"), url("a:///"))];

        let candidates = invalidation_candidates(&pairs, &url("a:///x/"));

        assert_eq!(
            candidates.iter().map(Url::as_str).collect::<Vec<_>>(),
            ["a:///x/"],
            "the default forwarding must survive a rewrite failure"
        );
    }
}

/// Eagerly validate an alias rule set: every chain must terminate within
/// [`MAX_ALIAS_HOPS`] rule applications and never revisit an address.
/// Root-independent by design — a real root can interrupt a
/// chain at dispatch (per-hop specificity), but roots come and go with
/// connections, so a rule set whose validity depended on a live root would be
/// a latent misconfiguration. Dangling chains (terminating in rule-free space
/// with no root) are legal and advertise as [`AliasState::Dangling`].
///
/// Used by [`AliasWrapperFactory`] at build time and by runtime connection
/// updates, so a dispatch-time `ChainTooLong` can
/// occur only under concurrent rule removal.
pub(crate) fn validate_alias_rules(rules: &[(Url, Url)]) -> Result<()> {
    // Dedup on the node, not the spelling. Two rules whose `from` differs only
    // by a trailing slash scope the same addresses, so an exact-string set let
    // both load; ranking then tied them and declaration order silently decided
    // which projection an address took. Rejecting at load makes the operator
    // say which one they meant.
    let mut seen = std::collections::HashSet::new();
    for (start, to) in rules {
        // A query is refused on BOTH sides, and the reason is the same one on
        // each: an address names a node, and a query is not part of what names
        // it.
        //
        // On `from` the failure is a silent NARROWING of a live rule.
        // Selection is `address::is_ancestor_or_self`, which does read the
        // query — its last comparison is exact equality against the prefix's
        // pin — so a query-bearing `from` matches that one spelling and no
        // extension of it. 0.2.0's `is_prefix_of` admitted an `&`-aligned
        // extension, so `from = https://h/pub?v=1` covered
        // `https://h/pub?v=1&download=1` and no longer would: the request
        // stops being rewritten and routes somewhere else entirely.
        //
        // On `to` the failure is that it applies only sometimes.
        // `address::replace_prefix` takes the query from the ADDRESS when the
        // address has one and from the replacement otherwise, so
        // `to = some-other://h/?hello` pins `some://h/path` but is silently
        // dropped from `some://h/path?v=2` — the one rewritten address whose
        // caller also cared about a query is the one the operator's pin does
        // not reach. Making it a merge instead was the alternative and was
        // withdrawn: it gains complexity in the merge for a feature nobody
        // asked for, and the same reasoning retired `plugin-http`'s
        // root-query merge in this release.
        //
        // A fragment is refused too, at the string boundary in [`parse_url`],
        // because `address::parse` strips one before a `Url` here could carry
        // it.
        //
        // The rule is located by its scheme, authority and path, rendered
        // through [`RedactedUrl`]: the query is the part being refused and is
        // exactly the part that carries a signature or an API key, and
        // `Error`'s redactor scrubs only the provider query names it knows, so
        // interpolating the URL would return `?api_key=…` verbatim to whatever
        // sink receives a startup failure.
        for (url, side) in [(start, "from"), (to, "to")] {
            // An authority-less rule is refused before anything renders it.
            // `RedactedUrl` writes `scheme://` followed by `path()`, and for
            // this class `path()` IS the whole post-scheme payload, userinfo
            // included — so rendering one would print the credential it exists
            // to hide, and manufacture a `://` that was never written. The
            // TOML loader cannot produce one (it parses through
            // `address::parse`, which refuses the class), but
            // `AliasWrapperFactory::with_rules` reaches here through bare
            // `canonicalize`, which does not.
            if url.cannot_be_a_base() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "alias rule `{side}` must have an authority; scheme '{}' was \
                         parsed as authority-less",
                        url.scheme()
                    ),
                ));
            }
            if url.query().is_some() {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!(
                        "alias rule `{side}` must not carry a query: {}. An address names a \
                         node, and a query is not part of what names it: on `from` it pins \
                         the rule to one exact spelling and no extension of it, and on `to` \
                         it survives only for callers whose own address carries no query. \
                         Write the rule without the query",
                        RedactedUrl(url)
                    ),
                ));
            }
        }
        // A `from` carrying credentials is refused, for the reason the authz
        // policy loader refuses a credential-bearing allow: matching compares
        // scheme, host, port and path, so `from = https://reader:token@h/reports/`
        // now covers the anonymous `https://h/reports/payroll` as well as
        // the address whose serialized form began with that authority, and
        // rewrites it onto `to`. On 0.2.0 the string comparison did not, so
        // this widens a live rule in the permissive direction with nothing
        // said. The rewrite is to delete the credentials from `from`: nothing
        // in matching ever consulted them.
        //
        // **`from` only**, and the reason is what the guard is about rather
        // than a judgement about credentials. A `from` SELECTS addresses, so
        // dropping userinfo from the comparison widens the set it selects. A
        // `to` is the address the rewrite produces; nothing compares it to a
        // caller's address, so there is no set to widen. What a backend then
        // does with userinfo on that address is the backend's own rule — the
        // HTTP one, for instance, authenticates from `root_url` and its
        // declared credential fields and puts neither a caller's nor an
        // alias's userinfo on the wire.
        if !start.username().is_empty() || start.password().is_some() {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "alias rule `from` must not carry credentials: {}. Alias matching \
                     compares scheme, host, port and path, so this rule covers its path \
                     for EVERY credential rather than the one written — on 0.2.0 the \
                     matcher compared the credential too, so this is a widening of a live \
                     rule. Write the prefix without the credentials to accept that scope; \
                     `to` may keep its own",
                    RedactedUrl(start)
                ),
            ));
        }
        if !seen.insert(ovstorage_layer::node_key(start)) {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("duplicate alias `from` prefix: {}", RedactedUrl(start)),
            ));
        }
        walk_chain(rules, start, |_| None)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Returned-address projection (physical → caller-facing)
//
// `chain` is the inverse of the alias hops the request's forward resolution
// applied, last hop first: for forward hops `h1 … hN`, the chain is
// `(to_N, from_N) … (to_1, from_1)`. Replaying exactly the applied hops in
// reverse maps a physical address on a returned result back to the caller's
// own spelling of the namespace — and nothing more. A request that was not
// rewritten carries an empty chain and projects as the identity, so a caller
// addressing a rule's target space directly gets results echoed in its own
// address space, and a caller entering a chain mid-way is
// mapped back only as far as its own entry point.
// ---------------------------------------------------------------------------

/// How returned addresses map back into the caller's namespace.
struct Projection {
    /// The request as the inner layer received it and as the caller wrote it,
    /// both without a query or userinfo. A result at or below the first is
    /// spelled under the second, so the part of the path the caller named
    /// keeps the caller's spelling even where an alias maps two spellings onto
    /// one key (an https endpoint's `a%2Bb` and `a+b` onto the S3 key `a+b`).
    head: Option<(Url, Url)>,
    /// The inverse of the forward rules `resolve` applied, in replay order.
    hops: Vec<(Url, Url)>,
}

impl Projection {
    /// The inverse of `hops` (the forward rules applied by `resolve`, in
    /// application order), with no caller spelling to keep.
    fn of_hops(hops: &[(Url, Url)]) -> Self {
        Self {
            head: None,
            hops: hops
                .iter()
                .rev()
                .map(|(from, to)| (to.clone(), from.clone()))
                .collect(),
        }
    }

    /// The projection for a request the caller wrote as `caller`, which
    /// `resolved` rewrote.
    fn back(resolved: &ResolvedAddress, caller: &Url) -> Self {
        let without_query = |url: &Url| {
            let mut url = address::wire_address(url);
            url.set_query(None);
            url
        };
        Self {
            head: (!resolved.hops.is_empty())
                .then(|| (without_query(&resolved.address), without_query(caller))),
            ..Self::of_hops(&resolved.hops)
        }
    }
}

/// Replay `chain` on `addr`. A result under the request's own address takes
/// the caller's spelling of it; any other result replays each `(to, from)`
/// hop whose `to` still prefixes it, one namespace outward. An empty chain is
/// the identity.
fn project_back(chain: &Projection, addr: &Url) -> Result<Url> {
    if let Some((received, written)) = &chain.head
        && address::is_ancestor_or_self(received, addr)
    {
        return address::replace_prefix(addr, received, written);
    }
    let mut current = addr.clone();
    for (to, from) in &chain.hops {
        if address::is_ancestor_or_self(to, &current) {
            current = address::replace_prefix(&current, to, from)?;
        }
    }
    Ok(current)
}

fn project_info(chain: &Projection, mut info: ObjectInfo) -> Result<ObjectInfo> {
    info.address = project_back(chain, &info.address)?;
    info.versioned_address = project_pin(chain, info.versioned_address.as_ref())?;
    Ok(info)
}

/// A pin is a full backend address of its own and is projected like `address`.
fn project_pin(chain: &Projection, pin: Option<&Url>) -> Result<Option<Url>> {
    pin.map(|pin| project_back(chain, pin)).transpose()
}

/// The address-less result of `update_metadata` / `create_directory`: only
/// its pin can name a physical address, so only the pin is projected.
fn project_item_info(chain: &Projection, mut info: BackendItemInfo) -> Result<BackendItemInfo> {
    info.versioned_address = project_pin(chain, info.versioned_address.as_ref())?;
    Ok(info)
}

fn project_read_result(chain: &Projection, result: ReadResult) -> Result<ReadResult> {
    match result {
        ReadResult::Bytes { bytes, info } => Ok(ReadResult::Bytes {
            bytes,
            info: project_info(chain, info)?,
        }),
        ReadResult::Stream { stream, info } => Ok(ReadResult::Stream {
            stream,
            info: project_info(chain, info)?,
        }),
        ReadResult::LocalDelegate(delegate) => Ok(ReadResult::LocalDelegate(project_delegate(
            chain, delegate,
        )?)),
        // A redirect carries an external URL and is left unprojected.
        ReadResult::Redirect(redirect) => Ok(ReadResult::Redirect(redirect)),
    }
}

fn project_delegate(chain: &Projection, mut delegate: LocalDelegate) -> Result<LocalDelegate> {
    delegate.info = project_info(chain, delegate.info)?;
    Ok(delegate)
}

fn project_write_result(chain: &Projection, mut result: WriteResult) -> Result<WriteResult> {
    result.info = project_info(chain, result.info)?;
    Ok(result)
}

fn project_write_step(chain: &Projection, step: WriteStep) -> Result<WriteStep> {
    match step {
        WriteStep::Done(result) => Ok(WriteStep::Done(project_write_result(chain, result)?)),
        // A redirect batch carries external URLs — left unprojected.
        WriteStep::Redirects(batch) => Ok(WriteStep::Redirects(batch)),
    }
}

/// Reverse-map the `address` on every `ChangeEvent::Object` flowing through a
/// watch stream. Readiness and gap events carry no address.
fn project_change_stream(chain: Projection, stream: ChangeStream) -> ChangeStream {
    stream.map_events(move |event| {
        let mut event = event?;
        if let ChangeEvent::Object { address, .. } = &mut event {
            *address = project_back(&chain, address)?;
        }
        Ok(event)
    })
}

/// A bare alias-facing root for direct alias introspection when a chain has no
/// terminating real root. The caller stamps its `source` and `alias_state`.
fn bare_alias_root(from: &Url) -> RootInfo {
    RootInfo {
        services: Vec::new(),
        services_refreshed_at_unix_nanos: 0,
        reads_in_place: false,
        case_insensitive: false,
        root: from.clone(),
        display_name: None,
        layer_kind: ALIAS_KIND.to_string(),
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
        user_metadata: UserMetadata::default(),
    }
}

/// Resolve an alias rule's chain against the advertised real roots — the
/// same [`walk_chain`] dispatch uses, answering the per-hop specificity
/// check from the snapshot — and classify the terminal state. Returns the
/// terminating root for a `Live` chain; `Dangling` chains terminate nowhere,
/// and a cap breach / cycle — impossible for an eagerly validated rule set
/// short of a concurrent rule change — reports `ChainTooLong`.
fn chain_terminal<'r>(
    rules: &[(Url, Url)],
    roots: &'r [RootInfo],
    target: &Url,
) -> (Option<&'r RootInfo>, AliasState) {
    let covering = |addr: &Url| {
        roots
            .iter()
            .filter(|root| address::root_covers(root, addr))
            .max_by_key(|root| Specificity::of(&root.root))
    };
    match walk_chain(rules, target, |addr| {
        covering(addr).map(|root| Specificity::of(&root.root))
    }) {
        Ok(resolved) => match covering(&resolved.address) {
            Some(root) => (Some(root), AliasState::Live),
            None => (None, AliasState::Dangling),
        },
        Err(error) => (
            None,
            AliasState::ChainTooLong {
                reason: error.message().to_string(),
            },
        ),
    }
}

/// The per-alias data [`project_advertised_roots`] needs to synthesize a
/// caller-facing alias root: the `(from, to)` rewrite, the rule's real
/// [`AliasSource`], and its presentation (`display_name`/`user_metadata`) so a
/// synthesized root carries the same presentation `list_connections` reports
/// for the alias connection (a bare `(from, to, source)` triple dropped the
/// presentation fields).
#[derive(Clone)]
struct AliasProjection {
    from: Url,
    to: Url,
    source: AliasSource,
    display_name: Option<String>,
    user_metadata: UserMetadata,
    /// Backend spelling aliases remain addressable but carry hidden
    /// presentation in discovery.
    derived: bool,
}

/// Synthesize the caller-facing root for one alias from its terminal state.
/// Shared by the snapshot projection and the `Removed`-delta path so both
/// stamp identical `Alias` source/state and presentation onto the root.
fn synthesize_alias_root(
    alias: &AliasProjection,
    terminal: Option<&RootInfo>,
    state: AliasState,
) -> RootInfo {
    let terminal_is_unscoped_file = matches!(state, AliasState::Live)
        && terminal.is_some_and(ovstorage_layer::is_unscoped_file_root);
    let mut root = match terminal {
        Some(target) => target.clone(),
        None => bare_alias_root(&alias.from),
    };
    if !terminal_is_unscoped_file {
        root.user_metadata
            .remove(ovstorage_layer::UNSCOPED_FILE_ROOT_METADATA_KEY);
    }
    root.root = alias.from.clone();
    root.source = RouteSource::Alias {
        to: alias.to.clone(),
        alias_source: alias.source.clone(),
    };
    // An alias root is a caller-facing mount, not a connection owner: clear any
    // owning target inherited from the terminal so this synthesized root never
    // advertises the physical backend's routing target. Auth delegation walks
    // the chain to the physical terminal and reads ITS `owning_target`, so this
    // is informational only.
    //
    // This is about a SYNTHESIZED root, and it does not extend to the inner
    // connection rows `list_connections` passes through. The value cleared here
    // would be a fact about a terminal root the caller was never shown, attached
    // to an object whose identity is the alias's. An inner connection row is the
    // opposite: unprojected, carrying the backend's own id, kind and addresses,
    // so its owning target is the truthful other half of its own key. See the
    // union in `list_connections`.
    root.owning_target = None;
    // This root describes the alias `from` prefix, whose matcher is exact;
    // the physical terminal's case rule does not describe the alias namespace.
    root.case_insensitive = false;
    root.alias_state = Some(state);
    // A generated spelling stays in the discovery state so snapshot and delta
    // consumers retain an addressable route, but it is not presented as a
    // browsable mount. Authored aliases are ordinary caller-facing mounts.
    root.visibility = if alias.derived {
        AddressVisibility::Hidden
    } else {
        AddressVisibility::Visible
    };
    root.visible = !alias.derived;
    // Thread the rule's presentation onto the projected root: an alias's own
    // `display_name` overrides the inherited target root's, and its
    // `user_metadata` is merged over any inherited from the terminal root.
    if alias.display_name.is_some() {
        root.display_name = alias.display_name.clone();
    }
    for (key, value) in &alias.user_metadata {
        root.user_metadata.insert(key.clone(), value.clone());
    }
    root
}

/// Apply the advertised-root projection to a set of roots: pass inner roots
/// through unchanged and synthesize a root for each alias whose chain
/// terminates at a present root (`Live`). Derived aliases carry hidden
/// presentation; dangling and overlong alias chains are omitted from discovery.
/// Shared by the initial
/// `list_address_roots` snapshot and every live root-update event so the two
/// stay consistent.
fn project_advertised_roots(
    aliases: &[AliasProjection],
    mut roots: Vec<RootInfo>,
) -> Vec<RootInfo> {
    let pairs: Vec<(Url, Url)> = aliases
        .iter()
        .map(|alias| (alias.from.clone(), alias.to.clone()))
        .collect();
    let mut alias_roots = Vec::new();
    for alias in aliases {
        let (terminal, state) = chain_terminal(&pairs, &roots, &alias.to);
        if matches!(&state, AliasState::Live) {
            alias_roots.push(synthesize_alias_root(alias, terminal, state));
        }
    }
    roots.extend(alias_roots);
    roots
}

/// Project a `Removed` delta. Unlike the other variants this must NOT re-run
/// full alias-root synthesis: [`project_advertised_roots`] synthesizes a root
/// for each alias with a `Live` terminal, so feeding it a `Removed`
/// delta would spuriously report every live alias root removed on any unrelated inner
/// removal.
/// Instead, emit removal only for (a) removed inner roots whose node no
/// still-live local rule names, and (b) alias roots whose backing chain terminated at
/// one of the removed inner roots. `surviving_roots` is the wrapper's current
/// inner-root snapshot after applying the removal; it lets the same-node shield
/// distinguish a live replacement alias from a dangling one that the next
/// snapshot will omit.
fn project_removed_roots(
    aliases: &[AliasProjection],
    removed: Vec<RootInfo>,
    surviving_roots: &[RootInfo],
) -> Vec<RootInfo> {
    let pairs: Vec<(Url, Url)> = aliases
        .iter()
        .map(|alias| (alias.from.clone(), alias.to.clone()))
        .collect();
    let mut out: Vec<RootInfo> = Vec::new();
    // Alias roots whose chain terminates at a removed inner root: resolve each
    // alias against ONLY the removed roots — a `Live` terminal
    // means the alias depended on a now-removed root and must be withdrawn too.
    for alias in aliases {
        let (terminal, state) = chain_terminal(&pairs, &removed, &alias.to);
        if let Some(terminal) = terminal {
            out.push(synthesize_alias_root(alias, Some(terminal), state));
        }
    }
    for root in removed {
        // An inner ALIAS root leaving an address one of THIS wrapper's LIVE
        // rules still names does not withdraw the address: the next snapshot
        // synthesizes the live replacement at the same node. A dangling local
        // rule provides no such shield — dangling aliases are omitted — so its
        // removal must propagate or a keyed delta consumer retains the stale
        // inner root forever. Reachable when an explicit local rule takes a
        // node over from an inner derived copy but resolves to no terminal.
        //
        // Two conditions, and BOTH are load-bearing.
        // Synthesized-only: a REAL inner root disappearing from a node a local
        // alias also names is a different event. The local alias root does not
        // stand in for it — a keyed delta consumer holds one entry per
        // address, so withholding the removal would leave it advertising the
        // departed root's `Live` state and capabilities forever, which no
        // later snapshot agrees with. The removal propagates, and the alias's
        // own root returns on the next rule change or resync.
        // Node-equal only: a removed root merely UNDER a local `from` is a
        // distinct address whose removal must propagate.
        let shielded = root.alias_state.is_some()
            && aliases.iter().any(|alias| {
                ovstorage_layer::node_key(&alias.from) == ovstorage_layer::node_key(&root.root)
                    && matches!(
                        chain_terminal(&pairs, surviving_roots, &alias.to).1,
                        AliasState::Live
                    )
            });
        if shielded {
            continue;
        }
        out.push(root);
    }
    out
}

/// Project the roots carried by a live [`RootInfoChange`] the same way the
/// snapshot is projected, so later updates cannot skip alias-root synthesis.
/// `Snapshot`/`Added`/`Updated` re-run the full synthesis; `Removed` uses
/// [`project_removed_roots`] so it
/// withdraws only the roots that went away (and the alias roots they backed),
/// never the whole alias projection.
///
/// KNOWN LIMITATION: for a PARTIAL `Added`/`Updated` payload
/// (an inner layer announcing one new root, as the conformance suite
/// requires), projection considers only that payload, so an alias whose target
/// is absent from it is not repeated in the delta. Address membership stays
/// correct because a keyed consumer retains its existing row, but per-root
/// metadata can lag a fresh snapshot. `inner_roots` deliberately tracks the
/// complete set only to decide whether a same-node removal has a live local
/// replacement; synthesizing every cached alias on each partial add/update
/// would spuriously repeat unrelated roots in the delta.
fn project_root_change(
    aliases: &[AliasProjection],
    change: RootInfoChange,
    inner_roots: &mut Vec<RootInfo>,
) -> RootInfoChange {
    match change {
        RootInfoChange::Snapshot(roots) => {
            *inner_roots = roots.clone();
            RootInfoChange::Snapshot(project_advertised_roots(aliases, roots))
        }
        RootInfoChange::Added(roots) => {
            upsert_inner_roots(inner_roots, &roots);
            RootInfoChange::Added(project_advertised_roots(aliases, roots))
        }
        RootInfoChange::Updated(roots) => {
            upsert_inner_roots(inner_roots, &roots);
            RootInfoChange::Updated(project_advertised_roots(aliases, roots))
        }
        // A `Removed` delta must only withdraw the roots that actually went
        // away — never re-synthesize the whole alias projection.
        RootInfoChange::Removed(roots) => {
            inner_roots.retain(|current| !roots.iter().any(|removed| removed.root == current.root));
            RootInfoChange::Removed(project_removed_roots(aliases, roots, inner_roots))
        }
    }
}

fn upsert_inner_roots(current: &mut Vec<RootInfo>, changed: &[RootInfo]) {
    for root in changed {
        if let Some(existing) = current.iter_mut().find(|item| item.root == root.root) {
            *existing = root.clone();
        } else {
            current.push(root.clone());
        }
    }
}

#[cfg(test)]
mod advertised_root_projection_tests {
    use super::*;

    fn url(value: &str) -> Url {
        Url::parse(value).unwrap()
    }

    // Start with `visible = true` deliberately: the projection must restore
    // the bool/enum invariant even for an inconsistent root received from an
    // inner layer.
    fn root(value: &str, visibility: AddressVisibility) -> RootInfo {
        let mut root = bare_alias_root(&url(value));
        root.visibility = visibility;
        root.visible = true;
        root
    }

    /// A root as an INNER alias wrapper would emit it: the same shape as
    /// [`root`] plus the `alias_state` marker that says the row was
    /// synthesized from a rule rather than advertised by a real backend.
    fn alias_root(value: &str, visibility: AddressVisibility) -> RootInfo {
        let mut root = root(value, visibility);
        root.alias_state = Some(AliasState::Live);
        root
    }

    fn alias(from: &str, to: &str) -> AliasProjection {
        AliasProjection {
            from: url(from),
            to: url(to),
            source: AliasSource::Static {
                layer: ConfigLayer::Programmatic,
            },
            display_name: None,
            user_metadata: UserMetadata::default(),
            derived: false,
        }
    }

    fn find<'a>(roots: &'a [RootInfo], value: &str) -> Option<&'a RootInfo> {
        let address = url(value);
        roots.iter().find(|root| root.root == address)
    }

    #[test]
    fn inner_roots_pass_through_with_their_visibility_unchanged() {
        let roots = vec![
            root("file:///visible/", AddressVisibility::Visible),
            root("file:///hidden/", AddressVisibility::Hidden),
            root("file:///suppressed/", AddressVisibility::Suppressed),
        ];
        let projected = project_advertised_roots(&[], roots.clone());
        assert_eq!(projected, roots);
    }

    #[test]
    fn synthesized_aliases_are_visible_independently_of_the_target() {
        let aliases = vec![alias("alias:///mount/", "file:///target/")];
        let projected = project_advertised_roots(
            &aliases,
            vec![root("file:///target/", AddressVisibility::Hidden)],
        );
        let mount = find(&projected, "alias:///mount/").unwrap();
        assert_eq!(mount.visibility, AddressVisibility::Visible);
        assert!(mount.visible);
    }

    /// An inner ALIAS root leaving a node a live local rule still names is not
    /// forwarded as a removal: the wrapper synthesizes a root at that `from`
    /// regardless of inner state, so a delta consumer that applied the
    /// removal would drop an address the next snapshot still lists. This is
    /// the notification half of derived-rule eviction — the inner wrapper's
    /// evicted derived copy leaves exactly as the local explicit rule takes
    /// the scope over.
    #[test]
    fn a_removal_at_a_live_local_alias_from_is_not_forwarded() {
        let aliases = vec![alias("https://held.example/pub/", "target:///r/")];
        let removed = vec![
            // The evicted inner derived copy's synthesized root, at
            // the same node as the local rule's `from`.
            alias_root("https://held.example/pub/", AddressVisibility::Hidden),
            // A root merely UNDER the local `from` is a distinct address and
            // its removal must still propagate.
            root("https://held.example/pub/sub/", AddressVisibility::Visible),
        ];

        let projected = project_removed_roots(
            &aliases,
            removed,
            &[root("target:///r/", AddressVisibility::Visible)],
        );

        assert!(
            find(&projected, "https://held.example/pub/").is_none(),
            "the locally-owned node is still advertised, so its removal is \
             suppressed: {projected:?}"
        );
        assert!(
            find(&projected, "https://held.example/pub/sub/").is_some(),
            "a distinct address under the from still withdraws"
        );
    }

    #[test]
    fn a_dangling_local_takeover_does_not_shield_the_inner_alias_removal() {
        let aliases = vec![alias("https://held.example/pub/", "missing:///target/")];
        let stale = alias_root("https://held.example/pub/", AddressVisibility::Hidden);
        let removed = vec![stale.clone()];

        let projected = project_removed_roots(&aliases, removed, &[]);
        let fresh = project_advertised_roots(&aliases, Vec::new());
        let mut keyed = HashMap::from([(stale.root.clone(), stale)]);
        for removal in &projected {
            keyed.remove(&removal.root);
        }

        assert!(
            find(&projected, "https://held.example/pub/").is_some(),
            "the stale inner alias must be withdrawn"
        );
        assert_eq!(
            keyed.keys().collect::<HashSet<_>>(),
            fresh.iter().map(|root| &root.root).collect::<HashSet<_>>(),
            "applying the removal must converge to the fresh snapshot"
        );
    }

    /// The other half of that guard: a REAL inner root at a node a local alias
    /// also names still withdraws. The local alias root is a different object
    /// at the same address, so withholding this removal would strand a keyed
    /// delta consumer advertising a departed root as live and capable.
    #[test]
    fn a_removal_of_a_real_root_under_a_local_alias_from_is_forwarded() {
        let aliases = vec![alias("https://held.example/pub/", "target:///r/")];
        let removed = vec![root(
            "https://held.example/pub/",
            AddressVisibility::Visible,
        )];

        let projected = project_removed_roots(&aliases, removed, &[]);

        assert!(
            find(&projected, "https://held.example/pub/").is_some(),
            "a real inner root's removal is a state change no local rule \
             stands in for: {projected:?}"
        );
    }

    #[test]
    fn a_case_insensitive_terminal_is_live_but_the_synthesized_alias_is_exact() {
        let alias = alias("alias:///Mount/", "file:///c:/data/x");
        let pairs = vec![(alias.from.clone(), alias.to.clone())];
        let mut physical = bare_alias_root(&address::parse("file:///C:/data/").unwrap());
        for case_insensitive in [false, true] {
            physical.case_insensitive = case_insensitive;
            let (terminal, state) =
                chain_terminal(&pairs, std::slice::from_ref(&physical), &alias.to);
            assert_eq!(
                state,
                if case_insensitive {
                    AliasState::Live
                } else {
                    AliasState::Dangling
                }
            );
            assert_eq!(terminal, case_insensitive.then_some(&physical));

            let synthesized = synthesize_alias_root(&alias, terminal, state.clone());
            assert_eq!(synthesized.root, alias.from);
            assert_eq!(synthesized.alias_state, Some(state));
            assert!(!synthesized.case_insensitive);
            assert!(!address::root_covers(
                &synthesized,
                &address::parse("alias:///mount/child").unwrap()
            ));
            assert_eq!(physical.case_insensitive, case_insensitive);
        }
    }

    #[test]
    fn unresolved_aliases_are_not_advertised() {
        let aliases = vec![
            alias("alias:///dangling/", "missing:///target/"),
            alias("alias:///cycle-a/", "alias:///cycle-b/"),
            alias("alias:///cycle-b/", "alias:///cycle-a/"),
        ];

        let pairs: Vec<(Url, Url)> = aliases
            .iter()
            .map(|alias| (alias.from.clone(), alias.to.clone()))
            .collect();
        assert_eq!(
            chain_terminal(&pairs, &[], &url("missing:///target/")).1,
            AliasState::Dangling
        );
        assert!(matches!(
            chain_terminal(&pairs, &[], &url("alias:///cycle-a/")).1,
            AliasState::ChainTooLong { .. }
        ));

        let projected = project_advertised_roots(&aliases, Vec::new());

        assert!(find(&projected, "alias:///dangling/").is_none());
        assert!(find(&projected, "alias:///cycle-a/").is_none());
        assert!(find(&projected, "alias:///cycle-b/").is_none());
    }
    #[test]
    fn derived_aliases_are_hidden_in_discovery() {
        let mut derived = alias("https://bucket.example/", "s3://bucket/");
        derived.derived = true;
        let projected = project_advertised_roots(
            &[derived],
            vec![root("s3://bucket/", AddressVisibility::Visible)],
        );

        assert!(find(&projected, "s3://bucket/").is_some());
        let alias = find(&projected, "https://bucket.example/")
            .expect("the addressable derived alias remains in the snapshot");
        assert_eq!(alias.visibility, AddressVisibility::Hidden);
        assert!(!alias.visible);
    }

    #[test]
    fn derived_aliases_stay_hidden_in_discovery_updates() {
        let mut derived = alias("https://bucket.example/", "s3://bucket/");
        derived.derived = true;
        let aliases = vec![derived];
        let target = root("s3://bucket/", AddressVisibility::Visible);
        let mut inner_roots = Vec::new();

        let changes = [
            project_root_change(
                &aliases,
                RootInfoChange::Snapshot(vec![target.clone()]),
                &mut inner_roots,
            ),
            project_root_change(
                &aliases,
                RootInfoChange::Added(vec![target.clone()]),
                &mut inner_roots,
            ),
            project_root_change(
                &aliases,
                RootInfoChange::Updated(vec![target.clone()]),
                &mut inner_roots,
            ),
            project_root_change(
                &aliases,
                RootInfoChange::Removed(vec![target]),
                &mut inner_roots,
            ),
        ];

        for change in changes {
            let roots = match change {
                RootInfoChange::Snapshot(roots)
                | RootInfoChange::Added(roots)
                | RootInfoChange::Updated(roots)
                | RootInfoChange::Removed(roots) => roots,
            };
            let alias = find(&roots, "https://bucket.example/")
                .expect("every discovery update retains the derived alias state");
            assert_eq!(alias.visibility, AddressVisibility::Hidden);
            assert!(!alias.visible);
        }
    }
}

#[cfg(test)]
mod sync_snapshot_tests {
    use super::*;

    struct SyncRootLayer {
        request: Url,
        root: RootInfo,
    }

    #[async_trait]
    impl Layer for SyncRootLayer {
        fn name(&self) -> &str {
            "sync-root"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("sync-root", LayerType::Backend, false)
        }

        fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
            if url == &self.request {
                Some(Ok(self.root.clone()))
            } else {
                Some(Err(Error::new(ErrorCode::NoRoute, "no matching root")))
            }
        }
    }

    fn url(value: &str) -> Url {
        Url::parse(value).unwrap()
    }

    fn wrapper() -> Arc<AliasWrapper> {
        let inner = Arc::new(SyncRootLayer {
            request: url("physical:///bucket/file"),
            root: bare_alias_root(&url("physical:///bucket/")),
        });
        AliasWrapper::new(
            "alias".to_string(),
            descriptor(ALIAS_KIND, LayerType::Wrapper, true),
            inner,
            RuleSet {
                aliases: vec![AliasRule {
                    id: ConnectionId("alias-1".into()),
                    from: url("alias:///bucket/"),
                    to: url("physical:///bucket/"),
                    source: AliasSource::Static {
                        layer: ConfigLayer::Programmatic,
                    },
                    display_name: None,
                    user_metadata: UserMetadata::new(),
                    derived_from: None,
                }],
            },
        )
    }

    #[test]
    fn sync_root_info_declines_when_rules_are_contended() {
        let wrapper = wrapper();
        let address = url("alias:///bucket/file");
        let writer = wrapper.rules.write();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let probe = scope.spawn(|| {
                tx.send(
                    wrapper
                        .root_info_for_cached(&address, &Extensions::new())
                        .is_none(),
                )
                .unwrap();
            });
            let declined = rx.recv_timeout(std::time::Duration::from_secs(1));
            drop(writer);
            probe.join().unwrap();
            assert!(declined.expect("sync probe must finish while the rules writer is held"));
        });
    }

    #[test]
    fn sync_root_info_uses_the_rewritten_address() {
        let wrapper = wrapper();
        let address = url("alias:///bucket/file");
        let info = wrapper
            .root_info_for_cached(&address, &Extensions::new())
            .unwrap()
            .unwrap();
        assert_eq!(info.alias_state, Some(AliasState::Live));
    }
}

#[cfg(test)]
mod derived_rule_tests {
    use super::*;

    fn owner() -> ConnectionKey {
        ConnectionKey {
            target: "s3".into(),
            id: ConnectionId("s3-1".into()),
        }
    }

    fn connection_with(spellings: Option<&str>, addresses: &[&str]) -> Connection {
        let mut user_metadata = UserMetadata::new();
        if let Some(value) = spellings {
            user_metadata.insert(ACCEPTED_URL_SPELLINGS_KEY.to_string(), value.to_string());
        }
        Connection {
            id: ConnectionId("s3-1".into()),
            backend_kind: "s3".into(),
            display_name: "S3 bucket".into(),
            source: ConnectionSource::Runtime { persisted: true },
            capabilities: Capabilities::empty(),
            current_addresses: addresses.iter().map(|a| Url::parse(a).unwrap()).collect(),
            auth_state: ConnectionAuthState::Anonymous,
            last_probed: None,
            user_metadata,
            owning_target: Some("s3".into()),
            access_mode: None,
            visible: None,
            realm: None,
        }
    }

    struct ReplacingLayer {
        current: Mutex<Option<Connection>>,
        successor: Mutex<Connection>,
        replace_gate: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        replace_committed: tokio::sync::Notify,
        scan_gate: Mutex<Option<tokio::sync::oneshot::Receiver<Result<()>>>>,
        scan_started: tokio::sync::Notify,
        replace_on_runtime_thread: Mutex<Option<bool>>,
    }

    #[async_trait]
    impl Layer for ReplacingLayer {
        fn name(&self) -> &str {
            "s3"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("s3", LayerType::Backend, true)
        }

        async fn add_connection(
            &self,
            request: Request<LayerConnectionRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            bail_if_cancelled(&cancel)?;
            assert_eq!(request.input.target, self.name());
            let connection = connection_with(Some("https://old.example/"), &["s3://old/"]);
            *self.current.lock() = Some(connection.clone());
            Ok(connection)
        }

        async fn replace_connection(
            &self,
            request: Request<ReplaceConnectionRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<Connection> {
            bail_if_cancelled(&cancel)?;
            assert_eq!(request.input.key.target, self.name());
            *self.replace_on_runtime_thread.lock() = Some(ovstorage_plugin::is_runtime_thread());
            let successor = {
                let mut current = self.current.lock();
                if current.as_ref().map(|row| &row.id) != Some(&request.input.key.id) {
                    return Err(Error::new(ErrorCode::NotFound, "unknown incumbent"));
                }
                let successor = self.successor.lock().clone();
                *current = Some(successor.clone());
                successor
            };
            self.replace_committed.notify_one();
            let replace_gate = self.replace_gate.lock().take();
            if let Some(replace_gate) = replace_gate {
                replace_gate
                    .await
                    .expect("release the committed replacement");
            }
            Ok(successor)
        }

        async fn remove_connection(
            &self,
            request: Request<ConnectionKey>,
            cancel: Option<CancellationToken>,
        ) -> Result<()> {
            bail_if_cancelled(&cancel)?;
            assert_eq!(request.input.target, self.name());
            let mut current = self.current.lock();
            if current.as_ref().map(|row| &row.id) != Some(&request.input.id) {
                return Err(Error::new(ErrorCode::NotFound, "unknown connection"));
            }
            *current = None;
            Ok(())
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            bail_if_cancelled(&cancel)?;
            let current = self.current.lock();
            if !current.as_ref().is_some_and(|connection| {
                connection
                    .current_addresses
                    .iter()
                    .any(|root| address::is_ancestor_or_self(root, &request.input.address))
            }) {
                return Err(Error::new(
                    ErrorCode::NoRoute,
                    "no live connection serves address",
                ));
            }
            Ok(ObjectInfo::from((
                request.input.address,
                BackendItemInfo {
                    kind: ObjectKind::File,
                    ..BackendItemInfo::default()
                },
            )))
        }

        async fn list_connections(
            &self,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
            let scan_gate = self.scan_gate.lock().take();
            if let Some(scan_gate) = scan_gate {
                self.scan_started.notify_one();
                scan_gate.await.expect("release the connection scan")?;
            }
            Ok((
                ConnectionSnapshot {
                    connections: self.current.lock().iter().cloned().collect(),
                    updates: false,
                },
                None,
            ))
        }
    }

    fn replacing_wrapper() -> Arc<AliasWrapper> {
        let mut successor = connection_with(Some("https://new.example/"), &["s3://new/"]);
        successor.id = ConnectionId("s3-2".into());
        replacing_wrapper_with(successor).0
    }

    fn replacing_wrapper_with(successor: Connection) -> (Arc<AliasWrapper>, Arc<ReplacingLayer>) {
        let inner = Arc::new(ReplacingLayer {
            current: Mutex::new(None),
            successor: Mutex::new(successor),
            replace_gate: Mutex::new(None),
            replace_committed: tokio::sync::Notify::new(),
            scan_gate: Mutex::new(None),
            scan_started: tokio::sync::Notify::new(),
            replace_on_runtime_thread: Mutex::new(None),
        });
        let wrapper = AliasWrapper::new(
            "alias".into(),
            descriptor(ALIAS_KIND, LayerType::Wrapper, true),
            inner.clone(),
            RuleSet::default(),
        );
        (wrapper, inner)
    }

    fn backend_request() -> ConnectionRequest {
        ConnectionRequest {
            backend_kind: "s3".into(),
            config: HashMap::new(),
            credentials: SecretBundle::default(),
            persist: false,
            display_name: None,
        }
    }

    #[tokio::test]
    async fn delegated_replace_runs_the_inner_layer_on_a_marked_runtime_thread() {
        let mut successor = connection_with(Some("https://new.example/"), &["s3://new/"]);
        successor.id = ConnectionId("s3-2".into());
        let (wrapper, inner) = replacing_wrapper_with(successor);
        wrapper
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "s3".into(),
                    connection: backend_request(),
                }),
                None,
            )
            .await
            .unwrap();
        wrapper
            .replace_connection(
                Request::new(ReplaceConnectionRequest {
                    key: owner(),
                    connection: backend_request(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(*inner.replace_on_runtime_thread.lock(), Some(true));
        assert!(!ovstorage_plugin::is_runtime_thread());
    }

    #[tokio::test]
    async fn delegated_replace_announces_successor_spellings_before_retiring_incumbent_spellings() {
        let wrapper = replacing_wrapper();
        let incumbent = wrapper
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "s3".into(),
                    connection: backend_request(),
                }),
                None,
            )
            .await
            .unwrap();
        let old_rules = wrapper.current_rules();
        assert_eq!(old_rules.aliases.len(), 1);
        let old_rule = &old_rules.aliases[0];
        assert_eq!(old_rule.from.as_str(), "https://old.example/");
        assert_eq!(old_rule.to, incumbent.current_addresses[0]);
        assert_eq!(old_rule.derived_from.as_ref(), Some(&owner()));
        let (_, updates) = wrapper
            .list_connections(&Extensions::new(), None)
            .await
            .unwrap();
        let mut updates = updates.unwrap();

        let error = wrapper
            .replace_connection(
                Request::new(ReplaceConnectionRequest {
                    key: ConnectionKey {
                        target: "s3".into(),
                        id: ConnectionId("missing".into()),
                    },
                    connection: backend_request(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
        assert!(Arc::ptr_eq(&old_rules, &wrapper.current_rules()));

        let successor = wrapper
            .replace_connection(
                Request::new(ReplaceConnectionRequest {
                    key: owner(),
                    connection: backend_request(),
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(successor.id.0, "s3-2");
        let new_rules = wrapper.current_rules();
        assert_eq!(new_rules.aliases.len(), 1);
        let new_rule = &new_rules.aliases[0];
        assert_eq!(new_rule.from.as_str(), "https://new.example/");
        assert_eq!(new_rule.to, successor.current_addresses[0]);
        assert_eq!(
            new_rule.derived_from.as_ref(),
            Some(&ConnectionKey {
                target: "s3".into(),
                id: successor.id,
            })
        );
        let changes = tokio::time::timeout(std::time::Duration::from_secs(1), async {
            vec![
                updates.next().await.unwrap().unwrap(),
                updates.next().await.unwrap().unwrap(),
            ]
        })
        .await
        .expect("replacement publishes both rule changes");
        assert_eq!(
            changes,
            vec![
                ConnectionChange::Added(alias_connection(new_rule, "alias")),
                ConnectionChange::Removed {
                    id: old_rule.id.clone(),
                },
            ]
        );
    }

    #[tokio::test]
    async fn delegated_replace_retains_spelling_while_scanning_and_when_the_scan_fails() {
        for successor_root in ["s3://old/", "s3://new/"] {
            for fail_scan in [false, true] {
                let mut successor =
                    connection_with(Some("https://old.example/"), &[successor_root]);
                successor.id = ConnectionId("s3-2".into());
                let (wrapper, inner) = replacing_wrapper_with(successor);
                wrapper
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "s3".into(),
                            connection: backend_request(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                let old_rules = wrapper.current_rules();
                let (_, updates) = wrapper
                    .list_connections(&Extensions::new(), None)
                    .await
                    .unwrap();
                let mut updates = updates.unwrap();
                let (release_scan, scan_gate) = tokio::sync::oneshot::channel();
                *inner.scan_gate.lock() = Some(scan_gate);
                let replacement = wrapper.replace_connection(
                    Request::new(ReplaceConnectionRequest {
                        key: owner(),
                        connection: backend_request(),
                    }),
                    None,
                );
                tokio::pin!(replacement);
                assert!(futures::poll!(&mut replacement).is_pending());
                tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    inner.scan_started.notified(),
                )
                .await
                .expect("the replacement reaches its scan");
                assert!(inner.scan_gate.lock().is_none(), "the scan is parked");
                let live = inner.current.lock().as_ref().unwrap().clone();
                assert_eq!(live.current_addresses[0].as_str(), successor_root);
                let handed_off = wrapper.current_rules();
                assert_eq!(handed_off.aliases.len(), 1);
                let handed_off_rule = &handed_off.aliases[0];
                assert_eq!(handed_off_rule.id, old_rules.aliases[0].id);
                assert_eq!(
                    handed_off_rule.derived_from.as_ref(),
                    Some(&derived_owner(&live, "s3"))
                );
                assert_eq!(handed_off_rule.to.as_str(), successor_root);
                let address = Url::parse("https://old.example/object").unwrap();
                let expected = Url::parse(successor_root).unwrap().join("object").unwrap();
                assert_eq!(
                    wrapper.resolve(&address, None).await.unwrap().address,
                    expected
                );
                if successor_root != "s3://old/" {
                    let error = inner
                        .stat(
                            Request::new(StatRequest {
                                address: Url::parse("s3://old/object").unwrap(),
                                options: StatOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(error.code(), ErrorCode::NoRoute);
                }
                for _ in 0..3 {
                    let info = wrapper
                        .stat(
                            Request::new(StatRequest {
                                address: address.clone(),
                                options: StatOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .expect("retained spelling serves the successor while the scan is parked");
                    assert_eq!(info.address, address);
                    assert!(futures::poll!(&mut replacement).is_pending());
                }
                let change =
                    tokio::time::timeout(std::time::Duration::from_secs(1), updates.next())
                        .await
                        .expect("the ownership handoff publishes before the scan completes")
                        .unwrap()
                        .unwrap();
                assert_eq!(
                    change,
                    ConnectionChange::Updated(alias_connection(handed_off_rule, "alias"))
                );
                assert!(futures::poll!(updates.next()).is_pending());

                release_scan
                    .send(if fail_scan {
                        Err(Error::new(ErrorCode::Transient, "connection scan failed"))
                    } else {
                        Ok(())
                    })
                    .unwrap();
                let replaced = replacement.await;
                let successor = if fail_scan {
                    assert_eq!(replaced.unwrap_err().code(), ErrorCode::CommitAmbiguous);
                    inner.current.lock().as_ref().unwrap().clone()
                } else {
                    replaced.unwrap()
                };
                assert_eq!(
                    wrapper.resolve(&address, None).await.unwrap().address,
                    expected
                );
                let new_rules = wrapper.current_rules();
                assert_eq!(new_rules.aliases.len(), 1);
                let new_rule = &new_rules.aliases[0];
                assert_eq!(new_rule.id, handed_off_rule.id);
                assert_eq!(
                    new_rule.derived_from.as_ref(),
                    Some(&derived_owner(&successor, "s3"))
                );
                assert!(futures::poll!(updates.next()).is_pending());
            }
        }
    }

    #[tokio::test]
    async fn delegated_replace_reconciles_after_the_caller_is_dropped() {
        for drop_before_handoff in [true, false] {
            let mut successor = connection_with(
                Some("https://old.example/\nhttps://new.example/"),
                &["s3://new/"],
            );
            successor.id = ConnectionId("s3-2".into());
            let (wrapper, inner) = replacing_wrapper_with(successor.clone());
            wrapper
                .add_connection(
                    Request::new(LayerConnectionRequest {
                        target: "s3".into(),
                        connection: backend_request(),
                    }),
                    None,
                )
                .await
                .unwrap();
            let mut updates = wrapper.rules.subscribe_primary();
            let (release_replace, replace_gate) = tokio::sync::oneshot::channel();
            if drop_before_handoff {
                *inner.replace_gate.lock() = Some(replace_gate);
            }
            let (release_scan, scan_gate) = tokio::sync::oneshot::channel();
            *inner.scan_gate.lock() = Some(scan_gate);
            let mut replacement = Box::pin(wrapper.replace_connection(
                Request::new(ReplaceConnectionRequest {
                    key: owner(),
                    connection: backend_request(),
                }),
                None,
            ));
            assert!(futures::poll!(&mut replacement).is_pending());
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                if drop_before_handoff {
                    inner.replace_committed.notified().await;
                } else {
                    inner.scan_started.notified().await;
                }
            })
            .await
            .expect("the inner swap commits before the caller is dropped");
            assert_eq!(inner.current.lock().as_ref().unwrap().id, successor.id);
            drop(replacement);
            if drop_before_handoff {
                release_replace.send(()).unwrap();
                tokio::time::timeout(
                    std::time::Duration::from_secs(1),
                    inner.scan_started.notified(),
                )
                .await
                .expect("the detached handoff reaches its scan");
            }
            let retained = Url::parse("https://old.example/object").unwrap();
            assert_eq!(
                wrapper
                    .resolve(&retained, None)
                    .await
                    .unwrap()
                    .address
                    .as_str(),
                "s3://new/object"
            );
            release_scan.send(Ok(())).unwrap();
            tokio::time::timeout(std::time::Duration::from_secs(1), async {
                loop {
                    if let ConnectionChange::Added(_) = updates.recv().await.unwrap() {
                        break;
                    }
                }
            })
            .await
            .expect("new spellings publish even after the caller is dropped");
            let rules = wrapper.current_rules();
            assert_eq!(rules.aliases.len(), 2);
            let successor_key = derived_owner(&successor, "s3");
            for rule in &rules.aliases {
                assert_eq!(rule.derived_from.as_ref(), Some(&successor_key));
                assert_eq!(rule.to.as_str(), "s3://new/");
            }
            for spelling in ["https://old.example/object", "https://new.example/object"] {
                let address = Url::parse(spelling).unwrap();
                let info = wrapper
                    .stat(
                        Request::new(StatRequest {
                            address: address.clone(),
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .expect("both spellings serve the live successor");
                assert_eq!(info.address, address);
            }
            wrapper
                .remove_connection(Request::new(successor_key), None)
                .await
                .unwrap();
            assert!(wrapper.current_rules().aliases.is_empty());
        }
    }

    #[test]
    fn delegated_replace_reconciles_after_the_callers_runtime_shuts_down() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let mut successor = connection_with(
            Some("https://old.example/\nhttps://new.example/"),
            &["s3://new/"],
        );
        successor.id = ConnectionId("s3-2".into());
        let (wrapper, inner) = replacing_wrapper_with(successor.clone());
        runtime.block_on(async {
            wrapper
                .add_connection(
                    Request::new(LayerConnectionRequest {
                        target: "s3".into(),
                        connection: backend_request(),
                    }),
                    None,
                )
                .await
                .unwrap();
        });
        let mut updates = wrapper.rules.subscribe_primary();
        let (release_scan, scan_gate) = tokio::sync::oneshot::channel();
        *inner.scan_gate.lock() = Some(scan_gate);
        runtime.block_on(async {
            let wrapper = wrapper.clone();
            let caller = tokio::spawn(async move {
                wrapper
                    .replace_connection(
                        Request::new(ReplaceConnectionRequest {
                            key: owner(),
                            connection: backend_request(),
                        }),
                        None,
                    )
                    .await
            });
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                inner.scan_started.notified(),
            )
            .await
            .expect("the post-commit scan is parked");
            caller.abort();
            assert!(caller.await.unwrap_err().is_cancelled());
        });
        drop(runtime);
        assert_eq!(inner.current.lock().as_ref().unwrap().id, successor.id);
        release_scan.send(Ok(())).unwrap();
        let observer = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        observer.block_on(async {
            tokio::time::timeout(std::time::Duration::from_secs(5), async {
                loop {
                    if let ConnectionChange::Added(_) = updates.recv().await.unwrap() {
                        break;
                    }
                }
            })
            .await
            .expect("handoff finishes after caller-runtime shutdown");
            let rules = wrapper.current_rules();
            assert_eq!(rules.aliases.len(), 2);
            for rule in &rules.aliases {
                assert_eq!(
                    rule.derived_from.as_ref(),
                    Some(&derived_owner(&successor, "s3"))
                );
                assert_eq!(rule.to.as_str(), "s3://new/");
            }
            for spelling in ["https://old.example/object", "https://new.example/object"] {
                assert_eq!(
                    wrapper
                        .resolve(&Url::parse(spelling).unwrap(), None)
                        .await
                        .unwrap()
                        .address
                        .as_str(),
                    "s3://new/object"
                );
            }
        });
    }

    #[test]
    fn delegated_replace_reconciles_without_a_tokio_runtime() {
        futures::executor::block_on(async {
            let wrapper = replacing_wrapper();
            wrapper
                .add_connection(
                    Request::new(LayerConnectionRequest {
                        target: "s3".into(),
                        connection: backend_request(),
                    }),
                    None,
                )
                .await
                .unwrap();
            let successor = wrapper
                .replace_connection(
                    Request::new(ReplaceConnectionRequest {
                        key: owner(),
                        connection: backend_request(),
                    }),
                    None,
                )
                .await
                .unwrap();
            let rules = wrapper.current_rules();
            assert_eq!(rules.aliases.len(), 1);
            assert_eq!(
                rules.aliases[0].derived_from.as_ref(),
                Some(&derived_owner(&successor, "s3"))
            );
            assert_eq!(rules.aliases[0].to.as_str(), "s3://new/");
        });
    }

    #[tokio::test]
    async fn delegated_replace_scan_failure_keeps_rules_owned_by_the_live_successor() {
        for (successor_root, retained_spelling) in [
            ("s3://old/", true),
            ("s3://new/", true),
            ("s3://new/", false),
        ] {
            for replace_again in [false, true] {
                let mut successor = connection_with(
                    Some(if retained_spelling {
                        "https://old.example/\nhttps://unscanned.example/"
                    } else {
                        "https://unscanned.example/"
                    }),
                    &[successor_root],
                );
                successor.id = ConnectionId("s3-2".into());
                let (wrapper, inner) = replacing_wrapper_with(successor.clone());
                wrapper
                    .add_connection(
                        Request::new(LayerConnectionRequest {
                            target: "s3".into(),
                            connection: backend_request(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                let (release_scan, scan_gate) = tokio::sync::oneshot::channel();
                *inner.scan_gate.lock() = Some(scan_gate);
                release_scan
                    .send(Err(Error::new(
                        ErrorCode::Transient,
                        "connection scan failed",
                    )))
                    .unwrap();
                let error = wrapper
                    .replace_connection(
                        Request::new(ReplaceConnectionRequest {
                            key: owner(),
                            connection: backend_request(),
                        }),
                        None,
                    )
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), ErrorCode::CommitAmbiguous);
                let (snapshot, _) = wrapper
                    .list_connections(&Extensions::new(), None)
                    .await
                    .unwrap();
                let live = snapshot
                    .connections
                    .iter()
                    .find(|connection| connection.backend_kind == "s3")
                    .unwrap();
                assert_eq!(live.id, successor.id);
                let successor_key = derived_owner(live, "s3");
                let rules = wrapper.current_rules();
                assert_eq!(
                    rules.aliases.len(),
                    usize::from(retained_spelling),
                    "new scopes require a successful scan"
                );
                if retained_spelling {
                    assert_eq!(rules.aliases[0].derived_from.as_ref(), Some(&successor_key));
                    assert_eq!(rules.aliases[0].to.as_str(), successor_root);
                }
                let address = Url::parse("https://old.example/object").unwrap();
                assert_eq!(
                    wrapper.resolve(&address, None).await.unwrap().address,
                    if retained_spelling {
                        Url::parse(successor_root).unwrap().join("object").unwrap()
                    } else {
                        address.clone()
                    }
                );

                if replace_again {
                    let mut next = connection_with(Some("https://old.example/"), &["s3://next/"]);
                    next.id = ConnectionId("s3-3".into());
                    *inner.successor.lock() = next;
                    let next = wrapper
                        .replace_connection(
                            Request::new(ReplaceConnectionRequest {
                                key: successor_key,
                                connection: backend_request(),
                            }),
                            None,
                        )
                        .await
                        .unwrap();
                    let rules = wrapper.current_rules();
                    assert_eq!(rules.aliases.len(), 1);
                    assert_eq!(
                        rules.aliases[0].derived_from.as_ref(),
                        Some(&derived_owner(&next, "s3"))
                    );
                    assert_eq!(
                        wrapper
                            .resolve(&address, None)
                            .await
                            .unwrap()
                            .address
                            .as_str(),
                        "s3://next/object"
                    );
                } else {
                    wrapper
                        .remove_connection(Request::new(successor_key), None)
                        .await
                        .unwrap();
                    assert!(wrapper.current_rules().aliases.is_empty());
                    assert_eq!(
                        wrapper.resolve(&address, None).await.unwrap().address,
                        address
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn overlapping_replacements_preserve_the_successors_spelling() {
        let mut successor = connection_with(Some("https://old.example/"), &["s3://old/"]);
        successor.id = ConnectionId("s3-2".into());
        let (wrapper, inner) = replacing_wrapper_with(successor);
        wrapper
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "s3".into(),
                    connection: backend_request(),
                }),
                None,
            )
            .await
            .unwrap();
        let (release_scan, scan_gate) = tokio::sync::oneshot::channel();
        *inner.scan_gate.lock() = Some(scan_gate);
        let first = wrapper.replace_connection(
            Request::new(ReplaceConnectionRequest {
                key: owner(),
                connection: backend_request(),
            }),
            None,
        );
        tokio::pin!(first);
        assert!(futures::poll!(&mut first).is_pending());
        tokio::time::timeout(
            std::time::Duration::from_secs(1),
            inner.scan_started.notified(),
        )
        .await
        .expect("the first replacement reaches its scan");
        assert!(inner.scan_gate.lock().is_none(), "the first scan is parked");

        inner.successor.lock().id = ConnectionId("s3-3".into());
        let second = wrapper.replace_connection(
            Request::new(ReplaceConnectionRequest {
                key: ConnectionKey {
                    target: "s3".into(),
                    id: ConnectionId("s3-2".into()),
                },
                connection: backend_request(),
            }),
            None,
        );
        tokio::pin!(second);
        assert!(futures::poll!(&mut second).is_pending());
        assert_eq!(inner.current.lock().as_ref().unwrap().id.0, "s3-2");

        release_scan.send(Ok(())).unwrap();
        assert_eq!(first.await.unwrap().id.0, "s3-2");
        let successor = second.await.unwrap();
        assert_eq!(successor.id.0, "s3-3");
        let rules = wrapper.current_rules();
        assert_eq!(rules.aliases.len(), 1);
        assert_eq!(
            rules.aliases[0].derived_from.as_ref(),
            Some(&ConnectionKey {
                target: "s3".into(),
                id: successor.id,
            })
        );
        let address = Url::parse("https://old.example/object").unwrap();
        assert_eq!(
            wrapper
                .resolve(&address, None)
                .await
                .unwrap()
                .address
                .as_str(),
            "s3://old/object"
        );
    }

    #[tokio::test]
    async fn replacing_an_alias_owned_connection_is_unsupported() {
        let wrapper = replacing_wrapper();
        let mut connection = backend_request();
        connection.backend_kind = ALIAS_KIND.into();
        connection.config.insert(
            "from".into(),
            ConfigValue::String("https://alias.example/".into()),
        );
        connection
            .config
            .insert("to".into(), ConfigValue::String("s3://bucket/".into()));
        let incumbent = wrapper
            .add_connection(
                Request::new(LayerConnectionRequest {
                    target: "alias".into(),
                    connection: connection.clone(),
                }),
                None,
            )
            .await
            .unwrap();
        let rules = wrapper.current_rules();
        let error = wrapper
            .replace_connection(
                Request::new(ReplaceConnectionRequest {
                    key: ConnectionKey {
                        target: "alias".into(),
                        id: incumbent.id,
                    },
                    connection,
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Unsupported);
        assert!(error.message().contains("remove-then-add"));
        assert!(Arc::ptr_eq(&rules, &wrapper.current_rules()));
    }

    #[test]
    fn spellings_derive_rules_onto_the_target_root() {
        let connection = connection_with(
            Some(
                "https://bucket.s3.us-west-2.amazonaws.com/\nhttps://s3.us-west-2.amazonaws.com/bucket/",
            ),
            &["s3://bucket/"],
        );
        let rules = derived_rules_from_connection(&connection, &owner());
        assert_eq!(rules.len(), 2);
        for rule in &rules {
            assert_eq!(rule.to.as_str(), "s3://bucket/");
            assert_eq!(rule.derived_from.as_ref(), Some(&owner()));
            // The rule regenerates from the backend connection; the ROW is
            // never persisted.
            assert_eq!(rule.source, AliasSource::Runtime { persisted: false });
        }
        assert_eq!(
            rules[0].from.as_str(),
            "https://bucket.s3.us-west-2.amazonaws.com/"
        );
        assert_eq!(
            rules[1].from.as_str(),
            "https://s3.us-west-2.amazonaws.com/bucket/"
        );
    }

    /// The spellings value crosses the ABI as an opaque string a foreign
    /// plugin is free to stamp, so each entry passes the SAME `parse_url`
    /// boundary an operator-written rule does — and a refused entry is
    /// skipped, not fatal to its neighbours.
    #[test]
    fn a_refused_entry_is_skipped_without_poisoning_its_neighbours() {
        let connection = connection_with(
            Some(
                "https://ok.example/\nhttps://bad.example/?sig=secret\nnot a url\nhttps://also-ok.example/",
            ),
            &["s3://bucket/"],
        );
        let froms: Vec<String> = derived_rules_from_connection(&connection, &owner())
            .iter()
            .map(|rule| rule.from.to_string())
            .collect();
        assert_eq!(
            froms,
            vec!["https://ok.example/", "https://also-ok.example/"]
        );
    }

    #[test]
    fn no_spellings_or_no_address_derives_nothing() {
        assert!(
            derived_rules_from_connection(&connection_with(None, &["s3://bucket/"]), &owner())
                .is_empty()
        );
        assert!(
            derived_rules_from_connection(
                &connection_with(Some("https://ok.example/"), &[]),
                &owner()
            )
            .is_empty()
        );
    }

    #[test]
    fn eviction_takes_derived_rules_only_and_matches_the_node() {
        let derived = derived_rules_from_connection(
            &connection_with(Some("https://held.example/pub/"), &["s3://bucket/"]),
            &owner(),
        );
        let explicit = AliasRule {
            id: ConnectionId("explicit".into()),
            // The other slash spelling of the same node: eviction keys on
            // `node_key`, exactly the identity the duplicate check uses.
            from: Url::parse("https://held.example/pub").unwrap(),
            to: Url::parse("s3://other/").unwrap(),
            source: AliasSource::Runtime { persisted: false },
            display_name: None,
            user_metadata: UserMetadata::new(),
            derived_from: None,
        };
        let mut rules = RuleSet {
            aliases: derived.clone(),
        };
        let evicted = evict_derived_duplicates(&mut rules, &explicit.from);
        assert_eq!(evicted, vec![derived[0].id.clone()]);
        assert!(rules.aliases.is_empty());

        // An explicit rule is never evicted, whatever scope is asked for.
        let mut rules = RuleSet {
            aliases: vec![explicit.clone()],
        };
        assert!(evict_derived_duplicates(&mut rules, &explicit.from).is_empty());
        assert_eq!(rules.aliases.len(), 1);
    }

    /// A derived scope is named in diagnostics by its ORIGIN alone. The scope
    /// comes from a backend's advertised spellings, which for a custom
    /// endpoint is the operator's endpoint URL — and an endpoint may carry a
    /// capability token as a path prefix. `RedactedUrl` keeps the path
    /// deliberately (it is how an operator identifies an address tree), so it
    /// is the wrong renderer for this data; `origin_only` is the rule for any
    /// message naming a route prefix, and `target`/`id` carry the diagnosis.
    #[test]
    fn a_derived_scope_is_named_by_origin_only_because_its_path_can_be_a_secret() {
        let rules = derived_rules_from_connection(
            &connection_with(
                Some("https://gateway.example/sas-capability-token/container/"),
                &["azure://account/container/"],
            ),
            &owner(),
        );
        let named = origin_only(&rules[0].from);
        assert_eq!(named, "https://gateway.example");
        assert!(
            !named.contains("sas-capability-token"),
            "a path-carried capability token must not reach a log line: {named}"
        );
        // Stated as a contrast, because the difference is the whole point: the
        // renderer used everywhere else in this file would print it.
        assert!(
            RedactedUrl(&rules[0].from)
                .to_string()
                .contains("sas-capability-token"),
            "if this stops being true, the reason this call site differs is gone"
        );
    }

    /// The derived-rule row carries its provenance for `list_connections`
    /// readers, alongside the ordinary alias contract key.
    #[test]
    fn the_connection_view_of_a_derived_rule_declares_its_provenance() {
        let rules = derived_rules_from_connection(
            &connection_with(Some("https://held.example/"), &["s3://bucket/"]),
            &owner(),
        );
        let view = alias_connection(&rules[0], "alias");
        assert_eq!(
            view.user_metadata
                .get(ALIAS_DERIVED_FROM_KEY)
                .map(String::as_str),
            Some("s3/s3-1")
        );
        assert_eq!(
            view.user_metadata.get(ALIAS_TO_KEY).map(String::as_str),
            Some("s3://bucket/")
        );
    }

    /// The provenance key is as reserved as its sibling: a patch writing
    /// it is refused rather than either forging "generated" onto an authored
    /// rule or returning `Ok` for a write projection silently overwrites.
    #[test]
    fn the_provenance_key_is_reserved_against_patching() {
        for key in [ALIAS_TO_KEY, ALIAS_DERIVED_FROM_KEY] {
            let mut patch = AttributePatch::default();
            patch
                .user_metadata
                .insert(key.to_string(), Some("forged".into()));
            let error = apply_presentation_patch(&mut None, &mut UserMetadata::new(), &patch)
                .expect_err("a wrapper-managed key must not be patchable");
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{key}");
            assert!(error.message().contains(key), "{}", error.message());
        }
        // An ordinary key still patches, so the guard is about the contract
        // keys and not about metadata patching in general.
        let mut patch = AttributePatch::default();
        patch
            .user_metadata
            .insert("note".to_string(), Some("mine".into()));
        let mut metadata = UserMetadata::new();
        apply_presentation_patch(&mut None, &mut metadata, &patch).unwrap();
        assert_eq!(metadata.get("note").map(String::as_str), Some("mine"));
    }

    /// The scheme-fallback marker is reserved on a different ground from the
    /// two wrapper keys: the shared route table treats a marked hostless
    /// root as the catch-all for its scheme, so a patch able to write the
    /// marker onto a projected root would turn an ordinary alias into a
    /// scheme-wide fallback the operator never granted.
    #[test]
    fn a_presentation_patch_cannot_set_the_scheme_fallback_marker() {
        let mut metadata = UserMetadata::new();
        let mut patch = AttributePatch::default();
        patch.user_metadata.insert(
            SCHEME_FALLBACK_KEY.to_string(),
            Some(ovstorage_plugin::fallback::SCHEME_FALLBACK_ANONYMOUS.into()),
        );
        let error = apply_presentation_patch(&mut Some("kept".into()), &mut metadata, &patch)
            .expect_err("the scheme-fallback marker must not be patchable");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error.message().contains(SCHEME_FALLBACK_KEY),
            "{}",
            error.message()
        );
        assert!(metadata.is_empty(), "a refused patch writes nothing");

        // The guard is on the key, not on the value: a removal of the marker
        // is refused the same way, so a caller cannot probe for its presence.
        let mut patch = AttributePatch::default();
        patch
            .user_metadata
            .insert(SCHEME_FALLBACK_KEY.to_string(), None);
        assert_eq!(
            apply_presentation_patch(&mut None, &mut metadata, &patch)
                .expect_err("removing the marker is refused too")
                .code(),
            ErrorCode::InvalidArgument
        );

        let mut patch = AttributePatch::default();
        patch.user_metadata.insert(
            UNSCOPED_FILE_ROOT_METADATA_KEY.to_string(),
            Some(ovstorage_plugin::UNSCOPED_FILE_ROOT_UNKNOWN_CASE.into()),
        );
        assert_eq!(
            apply_presentation_patch(&mut None, &mut metadata, &patch)
                .expect_err("the unscoped-file-root marker must not be patchable")
                .code(),
            ErrorCode::InvalidArgument
        );
    }
}

#[cfg(test)]
mod config_shape_tests {
    //! Parser coverage for the config shape produced by the host.
    //!
    //! The local marshaler is a hand-maintained mirror of
    //! `ovstorage::config::config_value_from_toml`. Host-side integration tests
    //! in `ovstorage/tests/stack/build_stack.rs` bind the real marshaler to this
    //! parser.
    use super::*;

    fn config_value_from_toml(key: &str, value: &toml::Value) -> Result<ConfigValue> {
        match value {
            toml::Value::String(value) => Ok(ConfigValue::String(value.clone())),
            toml::Value::Integer(value) => Ok(ConfigValue::Int(*value)),
            toml::Value::Boolean(value) => Ok(ConfigValue::Bool(*value)),
            toml::Value::Table(_) | toml::Value::Array(_) => {
                let mut wrapper = toml::value::Table::new();
                wrapper.insert(key.to_string(), value.clone());
                toml::to_string(&toml::Value::Table(wrapper))
                    .map(ConfigValue::Toml)
                    .map_err(|error| Error::new(ErrorCode::InvalidArgument, error.to_string()))
            }
            toml::Value::Float(_) | toml::Value::Datetime(_) => Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("config field '{key}' has an unsupported type"),
            )),
        }
    }

    /// Marshal `[[<key>]]`-shaped operator TOML through the mirrored host shape
    /// into a `LayerConfig`.
    fn marshaled_layer_config(key: &str, toml_body: &str) -> LayerConfig {
        let table: toml::Value = toml::from_str(toml_body).unwrap();
        let value = table.get(key).expect("array lives under the config key");
        let mut config = LayerConfig::new();
        config.insert(key.to_string(), config_value_from_toml(key, value).unwrap());
        config
    }

    #[test]
    fn operator_authored_aliases_parse_into_rules() {
        let config = marshaled_layer_config(
            "aliases",
            "[[aliases]]\nfrom = \"ov:///pub/\"\nto = \"file:///srv/\"\n",
        );
        let rules = parse_prefix_rules(&config, "aliases").unwrap();
        assert_eq!(rules.len(), 1, "operator alias rule was dropped: {rules:?}");
        assert_eq!(rules[0].0.as_str(), "ov:///pub/");
        assert_eq!(rules[0].1.as_str(), "file:///srv/");
    }

    /// A query and a fragment are both refused, in every rule field.
    ///
    /// An address names a node and neither component is part of what names it,
    /// so a config address carrying one is a component the operator believes is
    /// working that no code consults — and dropping it silently is what this
    /// refusal exists to stop.
    ///
    /// **The two are caught at different places, and that is structural.** A
    /// query survives `address::parse`, so `validate_alias_rules` can see it
    /// and does — which is what covers `AliasWrapperFactory::with_rules`, whose
    /// caller hands over `Url` values and never a string. A fragment does not
    /// survive: `canonicalize` strips it, so the only view that still contains
    /// one is the operator's raw string in `parse_url`.
    ///
    /// The good input is asserted beside each refusal, because a strip and a
    /// refusal are indistinguishable to a test that only checks the honest
    /// spelling loaded.
    #[test]
    fn a_query_or_a_fragment_is_refused_in_every_alias_rule_field() {
        // Fragment: on `from` and on `to`.
        for (key, toml, what) in [
            (
                "aliases",
                "[[aliases]]\nfrom = \"ov:///pub#note\"\nto = \"file:///srv/\"\n",
                "a fragment on `from`",
            ),
            (
                "aliases",
                "[[aliases]]\nfrom = \"ov:///pub\"\nto = \"file:///srv/#note\"\n",
                "a fragment on `to`",
            ),
            (
                "aliases",
                "[[aliases]]\nfrom = \"ov:///pub?v=1\"\nto = \"file:///srv/\"\n",
                "a query on `from`",
            ),
            (
                "aliases",
                "[[aliases]]\nfrom = \"ov:///pub\"\nto = \"file:///srv/?v=1\"\n",
                "a query on `to`",
            ),
        ] {
            let config = marshaled_layer_config(key, toml);
            let error = parse_prefix_rules(&config, key)
                .err()
                .unwrap_or_else(|| panic!("{what} must be refused"));
            assert_eq!(error.code(), ErrorCode::InvalidArgument, "{what}");
            let component = if what.contains("fragment") {
                "fragment"
            } else {
                "query"
            };
            assert!(
                error.message().contains(component),
                "{what}: the refusal must name what it refused: {}",
                error.message()
            );
        }

        // The good input: the same rules without either component load, and
        // they load as the addresses that were written.
        let aliases = marshaled_layer_config(
            "aliases",
            "[[aliases]]\nfrom = \"ov:///pub\"\nto = \"file:///srv/\"\n",
        );
        let rules = parse_prefix_rules(&aliases, "aliases").expect("the ordinary rule loads");
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].0.as_str(), "ov:///pub");
        assert_eq!(rules[0].1.as_str(), "file:///srv/");

        // `%23` and `%3F` are literal key bytes and survive as ones, which is
        // what stops the refusals above from being a blanket ban on `#` and `?`.
        let escaped = marshaled_layer_config(
            "aliases",
            "[[aliases]]\nfrom = \"ov:///pub%23note%3Fx/\"\nto = \"file:///srv/\"\n",
        );
        assert_eq!(
            parse_prefix_rules(&escaped, "aliases").unwrap()[0]
                .0
                .as_str(),
            "ov:///pub%23note%3Fx/"
        );

        // The `Url`-typed path has no string to scan, so the query refusal
        // there is the validators'. Both sides, or `to` would be the exception
        // the rule says there is not.
        for (from, to) in [
            ("ov:///pub/?v=1", "file:///srv/"),
            ("ov:///pub/", "some-other:///?hello"),
        ] {
            let error =
                validate_alias_rules(&[(Url::parse(from).unwrap(), Url::parse(to).unwrap())])
                    .expect_err("a query on either side must be refused");
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
        }
        validate_alias_rules(&[(
            Url::parse("ov:///pub/").unwrap(),
            Url::parse("file:///srv/").unwrap(),
        )])
        .expect("the query-free pair is the ordinary case");
    }

    #[test]
    fn legacy_inline_rule_spelling_still_parses() {
        // Hand-built `ConfigValue::Toml` fragments (older tests, direct callers)
        // use the inline `[[rule]]` array name; `#[serde(alias)]` keeps it
        // working alongside the canonical config-key spelling.
        let mut config = LayerConfig::new();
        config.insert(
            "aliases".to_string(),
            ConfigValue::Toml(
                "[[rule]]\nfrom = \"ov:///pub/\"\nto = \"file:///srv/\"\n".to_string(),
            ),
        );
        assert_eq!(parse_prefix_rules(&config, "aliases").unwrap().len(), 1);
    }
}

// ---------------------------------------------------------------------------
// Mutable rule set + connection identities
// ---------------------------------------------------------------------------

// The `user_metadata` keys stamped on alias connections
// are the public host-facing contract (a host rebuilds from/to from
// a `list_connections` row), so they live in `crate::layers` alongside
// `ALIAS_KIND`; alias the exports here to keep the local call sites terse.
use crate::layers::ALIAS_TO_METADATA_KEY as ALIAS_TO_KEY;
// The derived-rule contract keys live in `ovstorage-layer` (the crate the
// backend plugins that PRODUCE the spellings also share); aliased to the same
// terse shape as the wrapper's own keys above.
use ovstorage_plugin::ACCEPTED_URL_SPELLINGS_METADATA_KEY as ACCEPTED_URL_SPELLINGS_KEY;
use ovstorage_plugin::ALIAS_DERIVED_FROM_METADATA_KEY as ALIAS_DERIVED_FROM_KEY;
// The scheme-fallback marker is stamped only by a backend whose operator
// granted the fallback; the wrapper refuses it on a patch so a projected root
// cannot be forged into the catch-all for its scheme.
use ovstorage_plugin::UNSCOPED_FILE_ROOT_METADATA_KEY as UNSCOPED_FILE_ROOT_KEY;
use ovstorage_plugin::fallback::SCHEME_FALLBACK_METADATA_KEY as SCHEME_FALLBACK_KEY;

/// One credentialless alias connection: a `(from → to)` URL-rewrite rule with a
/// `(target, id)` identity for CRUD. Carries no visibility of its own.
#[derive(Clone)]
struct AliasRule {
    id: ConnectionId,
    from: Url,
    to: Url,
    source: AliasSource,
    display_name: Option<String>,
    user_metadata: UserMetadata,
    /// The backend connection this rule was derived from, when the rule was
    /// auto-generated from that connection's accepted-URL-spellings metadata
    /// ([`ACCEPTED_URL_SPELLINGS_METADATA_KEY`]) rather than authored.
    /// `Some` keys the rule's withdrawal when the backend connection is
    /// removed and marks the row ([`ALIAS_DERIVED_FROM_KEY`]) in
    /// `list_connections` output; it also makes the rule evictable by an
    /// explicit operator rule on the same scope. Never `Some` for a rule that
    /// entered through config or the connection vtable.
    derived_from: Option<ConnectionKey>,
}

/// The wrapper's full rule state, swapped atomically as a unit so a reader that
/// cloned the `Arc` sees a consistent set across a whole operation even as a
/// writer installs a new one.
#[derive(Clone, Default)]
struct RuleSet {
    aliases: Vec<AliasRule>,
}

impl RuleSet {
    /// The alias `(from, to)` pairs, in registration order, for the shared
    /// chain-resolution helpers ([`walk_chain`], [`chain_terminal`]).
    fn alias_pairs(&self) -> Vec<(Url, Url)> {
        self.aliases
            .iter()
            .map(|rule| (rule.from.clone(), rule.to.clone()))
            .collect()
    }

    /// The alias pairs that may answer a CALLER's `addr`.
    ///
    /// Identical to [`Self::alias_pairs`] except that generated rules stand
    /// aside for an address carrying a query they do not recognize — a
    /// presigned or SAS URL, whose signature would stop meaning anything once
    /// rewritten onto the canonical form and be replaced by the connection's
    /// own credentials. See
    /// [`ovstorage_layer::generated_rule_may_answer`] for why that is the one
    /// class a generated rule declines, and why an authored rule still takes
    /// it.
    ///
    /// Used by the walk that serves caller addresses. Advertisement and
    /// validation keep [`Self::alias_pairs`]: a rule set's validity, and the
    /// roots it projects, are properties of the rules rather than of any one
    /// request.
    fn alias_pairs_for(&self, addr: &Url) -> Vec<(Url, Url)> {
        if ovstorage_layer::generated_rule_may_answer(addr) {
            return self.alias_pairs();
        }
        self.aliases
            .iter()
            .filter(|rule| rule.derived_from.is_none())
            .map(|rule| (rule.from.clone(), rule.to.clone()))
            .collect()
    }

    /// The alias projections, in registration order, for
    /// [`project_advertised_roots`]: each synthesized root's
    /// `RouteSource::Alias` carries the rule's real [`AliasSource`] so
    /// discovery agrees with what `list_connections` reports (a runtime/broker
    /// alias is not mislabelled `Static`), and its presentation
    /// (`display_name`/`user_metadata`) is threaded onto the projected root.
    fn alias_projection(&self) -> Vec<AliasProjection> {
        self.aliases
            .iter()
            .map(|rule| AliasProjection {
                from: rule.from.clone(),
                to: rule.to.clone(),
                source: rule.source.clone(),
                display_name: rule.display_name.clone(),
                user_metadata: rule.user_metadata.clone(),
                derived: rule.derived_from.is_some(),
            })
            .collect()
    }

    fn contains_id(&self, id: &ConnectionId) -> bool {
        self.aliases.iter().any(|rule| &rule.id == id)
    }
}

/// Map a rule's `AliasSource` onto the equivalent `ConnectionSource` for
/// `list_connections` reporting.
fn connection_source(source: &AliasSource) -> ConnectionSource {
    match source {
        AliasSource::Static { layer } => ConnectionSource::Static { layer: *layer },
        AliasSource::Runtime { persisted } => ConnectionSource::Runtime {
            persisted: *persisted,
        },
        AliasSource::BrokerDelivered { broker_principal } => ConnectionSource::BrokerDelivered {
            broker_principal: broker_principal.clone(),
        },
    }
}

/// The `Connection` view of an alias rule: credentialless (`Anonymous`), with
/// the rewrite target and rule kind stamped into `user_metadata` for host
/// reconstruction.
/// `target` is the wrapper's own instance name: these rows are the wrapper's,
/// so the `ConnectionKey` that reaches one names the wrapper and not the
/// backend behind it. Taken as a parameter rather than stamped by the caller
/// so the compiler refuses a construction site that forgot it.
fn alias_connection(rule: &AliasRule, target: &str) -> Connection {
    let mut user_metadata = rule.user_metadata.clone();
    user_metadata.insert(ALIAS_TO_KEY.to_string(), rule.to.to_string());
    // A derived rule declares its provenance so a host reading
    // `list_connections` can tell it from an operator-authored rule — and can
    // see which backend connection re-registering would bring it back.
    if let Some(owner) = &rule.derived_from {
        user_metadata.insert(
            ALIAS_DERIVED_FROM_KEY.to_string(),
            format!("{}/{}", owner.target, owner.id.0),
        );
    }
    Connection {
        id: rule.id.clone(),
        backend_kind: ALIAS_KIND.to_string(),
        display_name: rule
            .display_name
            .clone()
            .unwrap_or_else(|| rule.from.to_string()),
        source: connection_source(&rule.source),
        capabilities: Capabilities::empty(),
        current_addresses: vec![rule.from.clone()],
        auth_state: ConnectionAuthState::Anonymous,
        last_probed: None,
        user_metadata,
        owning_target: Some(target.to_string()),
        access_mode: None,
        visible: None,
        realm: None,
    }
}

// ---------------------------------------------------------------------------
// Derived rules — hidden aliases auto-generated from a backend connection's
// accepted-URL-spellings metadata
//
// A backend that wants the ordinary URLs of its data to resolve stamps
// `ACCEPTED_URL_SPELLINGS_KEY` onto its `Connection` rows (s3, azure and
// huggingface do, next to their endpoint derivation). This wrapper is the
// pass-through for every registration — build-time `[[connections]]` and
// runtime adds both dispatch `add_connection` from the Stack root — so it
// reads the key off the row a delegated registration returns (plus one
// build-time scan for connections a backend factory seeded from its own layer
// config, which never cross the vtable) and installs one rule per spelling.
// These rules remain addressable but their synthesized roots are omitted from
// listings, so the canonical form is the only advertised spelling.
//
// Ground rules, each the resolution of a real hazard:
//
// - **Generation never fails a registration.** A colliding or
//   chain-invalidating spelling is skipped with a warning; the backend
//   connection the operator asked for is not held hostage by a convenience.
// - **Explicit beats derived.** An operator rule on the same scope evicts the
//   derived rule instead of being refused as a duplicate of a rule nobody
//   wrote ([`evict_derived_duplicates`]); the reverse direction — a derived
//   spelling colliding with any existing rule — skips the spelling.
// - **No authz widening.** Nothing here touches authorization: policy
//   evaluates the caller-supplied address BEFORE alias resolution and is
//   deny-all when absent, so in a gated deployment a derived alias does
//   nothing until the operator grants its `from` space. That is the settled
//   model, stated in the operator docs, not a bug.
// - **Never persisted.** A derived rule regenerates from whatever re-registers
//   the backend connection (config replay on rebuild, a runtime re-add) and is
//   withdrawn when the connection is removed. It carries its provenance in
//   `ALIAS_DERIVED_FROM_KEY` so `list_connections` output distinguishes it.
// - **Derivation runs at registration only.** A spellings key patched onto a
//   row later via `update_connection_attributes` does nothing until the
//   connection re-registers — no new capability, since anyone who can patch
//   attributes could already add alias rules directly.
// ---------------------------------------------------------------------------

/// Evict derived rules scoping the same node as `from` (exact `node_key`
/// match, the same identity [`validate_alias_rules`] dedups on), returning
/// the evicted ids for `ConnectionChange::Removed` announcement. Only
/// `derived_from: Some` rows are touched — two operator rules on one scope
/// stay a load/add error.
fn evict_derived_duplicates(rules: &mut RuleSet, from: &Url) -> Vec<ConnectionId> {
    let key = ovstorage_layer::node_key(from);
    let mut evicted = Vec::new();
    rules.aliases.retain(|rule| {
        if rule.derived_from.is_some() && ovstorage_layer::node_key(&rule.from) == key {
            evicted.push(rule.id.clone());
            false
        } else {
            true
        }
    });
    evicted
}

/// Map a backend connection's [`ConnectionSource`] onto the [`AliasSource`] a
/// rule derived from it carries: the rule's provenance IS the backend
/// connection's registration (a static connection's derived rules regenerate
/// from config on every rebuild, a runtime one's from re-adding it), so the
/// mapping mirrors [`connection_source`] exactly — with `persisted` forced to
/// `false`, because the RULE is never written anywhere: what persists is the
/// backend connection it regenerates from.
fn derived_alias_source(source: &ConnectionSource) -> AliasSource {
    match source {
        ConnectionSource::Static { layer } => AliasSource::Static { layer: *layer },
        ConnectionSource::Runtime { .. } => AliasSource::Runtime { persisted: false },
        ConnectionSource::BrokerDelivered { broker_principal } => AliasSource::BrokerDelivered {
            broker_principal: broker_principal.clone(),
        },
    }
}

/// The derived-rule candidates for one backend connection: one
/// `from = spelling → to = advertised root` rule per entry of its
/// accepted-URL-spellings metadata. Candidates only — installation
/// ([`AliasWrapper::install_derived_rules`]) still checks each against the
/// live rule set. Empty when the row carries no spellings, advertises no
/// address to rewrite onto, or every entry is refused.
///
/// Each entry passes [`parse_url`] — the SAME boundary an operator-written
/// rule crosses, so a foreign plugin stamping the key cannot smuggle in a
/// query- or fragment-bearing prefix the TOML path refuses. A refused entry
/// is skipped with a warning rather than poisoning its neighbours.
fn derived_rules_from_connection(connection: &Connection, owner: &ConnectionKey) -> Vec<AliasRule> {
    let Some(value) = connection.user_metadata.get(ACCEPTED_URL_SPELLINGS_KEY) else {
        return Vec::new();
    };
    let Some(to) = connection.current_addresses.first() else {
        tracing::warn!(
            target = %owner.target,
            id = %owner.id.0,
            "connection advertises accepted URL spellings but no address; \
             no alias rules derived"
        );
        return Vec::new();
    };
    decode_url_spellings(value)
        .filter_map(|entry| match parse_url(entry, ACCEPTED_URL_SPELLINGS_KEY) {
            Ok(from) => Some(AliasRule {
                id: ConnectionId(fresh_id("alias")),
                from,
                to: to.clone(),
                source: derived_alias_source(&connection.source),
                display_name: None,
                user_metadata: UserMetadata::new(),
                derived_from: Some(owner.clone()),
            }),
            Err(error) => {
                tracing::warn!(
                    target = %owner.target,
                    id = %owner.id.0,
                    error = %error.message(),
                    "skipping an accepted-URL-spellings entry the alias rule \
                     boundary refuses"
                );
                None
            }
        })
        .collect()
}

fn config_url(connection: &ConnectionRequest, key: &str) -> Result<Url> {
    match connection.config.get(key) {
        Some(ConfigValue::String(text)) => parse_url(text, key),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("alias connection `{key}` must be a string"),
        )),
        None => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("alias connection config needs `{key}`"),
        )),
    }
}

/// The caller-supplied connection id (`config.id`), else a freshly minted one.
/// A caller-supplied id makes `(target, id)` stable across a config replay
/// (the `[[connections]] target = "alias"` form); the fresh fallback lets simpler
/// callers (a programmatic `add_connection` that omits `id`) not care about ids.
/// A present-but-invalid `id`
/// (non-string, e.g. a TOML integer, or empty) is an `InvalidArgument` rather
/// than a silent fresh mint — minting would break `(target, id)`
/// stability across replay, giving a persisted entry a new id every restart.
fn connection_id(connection: &ConnectionRequest) -> Result<ConnectionId> {
    match connection.config.get("id") {
        None => Ok(ConnectionId(fresh_id("alias"))),
        Some(ConfigValue::String(text)) if !text.is_empty() => Ok(ConnectionId(text.clone())),
        Some(ConfigValue::String(_)) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "alias connection `id` must be a non-empty string",
        )),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            "alias connection `id` must be a string",
        )),
    }
}

/// Which owned connection shape a request config describes.
enum RuleFragment {
    Alias { from: Url, to: Url },
}

/// Parse exactly one alias rule from a request config: `{from, to}` plus the
/// optional stable connection `id`.
fn parse_rule_fragment(connection: &ConnectionRequest) -> Result<RuleFragment> {
    let config = &connection.config;
    if config
        .keys()
        .any(|key| !matches!(key.as_str(), "from" | "to" | "id"))
    {
        Err(Error::new(
            ErrorCode::InvalidArgument,
            "alias connections accept only `from`, `to`, and optional `id`; use the hide layer for presentation and authorization policy for denial",
        ))
    } else {
        Ok(RuleFragment::Alias {
            from: config_url(connection, "from")?,
            to: config_url(connection, "to")?,
        })
    }
}

// ---------------------------------------------------------------------------
// AliasWrapper
// ---------------------------------------------------------------------------

/// Parsed alias rules injected by a host that already holds
/// canonical URLs, avoiding a serialize-and-parse round trip through layer
/// configuration.
#[derive(Default, Clone)]
pub struct AliasRules {
    pub aliases: Vec<(Url, Url)>,
}

/// [`WrapperFactory`] for the `alias` wrapper kind ([`ALIAS_KIND`]).
#[derive(Default)]
pub struct AliasWrapperFactory {
    /// When set, created wrappers seed their rule set from these in-process
    /// [`AliasRules`] directly, bypassing the `aliases` TOML config
    /// keys. Bespoke Stack builders already hold the catalogs as parsed `Url`s,
    /// so injecting them skips a
    /// pointless serialize→parse round-trip (and its `.expect("… serialize")`
    /// panic surface) on every epoch-gated rebuild. Mirrors
    /// the byte-cache plugin's cache-injected factory constructor.
    rules: Option<AliasRules>,
}

impl AliasWrapperFactory {
    /// Build a factory whose wrappers seed from `rules` directly, ignoring the
    /// `aliases` config key — the in-process bespoke-Stack
    /// injection. The cacheless [`AliasWrapperFactory::default`] stays registered
    /// as the default for the external-TOML config path.
    pub fn with_rules(rules: AliasRules) -> Self {
        Self { rules: Some(rules) }
    }
}

#[async_trait]
impl WrapperFactory for AliasWrapperFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        // Alias is the connection owner (accepts_connections = true); it owns
        // the connection lifecycle.
        let mut descriptor = descriptor(ALIAS_KIND, LayerType::Wrapper, true);
        // The one layer key. The schema has no array kind, so the field is
        // `Text` and its help gives the shape.
        descriptor.config_schema.push(config_field(
            "aliases",
            "Aliases",
            ConfigFieldKind::Text,
            "Static alias rules: a TOML array of `{ from = \"<prefix>\", to = \"<target>\" }` \
             tables, each rewriting addresses under `from` onto `to` (default none)",
        ));
        // Retired, and refused in `create_wrapper`. A host refuses a layer key
        // its kind does not declare before it calls the factory, so the key is
        // declared to let that refusal, which names the replacements, reach
        // the operator.
        descriptor.config_schema.push(ConfigField {
            advanced: true,
            ..config_field(
                "visibility",
                "Visibility (retired)",
                ConfigFieldKind::Text,
                "Retired: a layer that sets it is refused. Use a `hide` layer or an \
                 authorization policy",
            )
        });
        descriptor
    }

    async fn create_wrapper(
        &self,
        name: &str,
        config: &LayerConfig,
        inner: LayerHandle,
        cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        // Injected in-process rules win over the TOML config keys (the same
        // injected-beats-config precedence the cache wrappers use). The rules
        // are canonicalized exactly as the TOML path's `address::parse` would,
        // so direct injection is behavior-identical to the round-trip it
        // replaces — the endpoints are already canonical (host lowercasing,
        // path normalization applied when the alias rules are ingested),
        // so this is idempotent, but it keeps the two paths provably equal.
        //
        // The two paths differ on a fragment, and only a fragment. The TOML
        // path refuses one in `parse_url`, which sees the operator's string;
        // this path is handed a `Url`, and `canonicalize` strips the fragment
        // it may carry — there is no string left to refuse on, and no
        // post-parse view in which the fragment still exists. That is the whole
        // of the divergence: it is the string boundary that can enforce the
        // rule, and an in-process caller building `Url`s is past it. Every
        // other refusal is in `validate_alias_rules`, which both paths reach.
        // The retired `visibility` key is refused before the alias source is
        // chosen, so it fails closed on both paths. Gating it inside the `None`
        // arm let an injected-rules (`with_rules`) build silently drop an
        // operator-supplied `visibility`, while the TOML path failed — a
        // bespoke stack could build against invalid config the config path
        // rejects.
        if config.contains_key("visibility") {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "alias layer does not accept `visibility`; use a hide layer or authorization policy",
            ));
        }
        let aliases = match &self.rules {
            Some(rules) => rules
                .aliases
                .iter()
                .map(|(from, to)| (canonicalize(from.clone()), canonicalize(to.clone())))
                .collect::<Vec<_>>(),
            None => parse_prefix_rules(config, "aliases")?,
        };
        // Eager validation: a cycling or over-cap rule set is rejected at
        // build time, so dispatch-time `ChainTooLong` occurs only under
        // concurrent rule changes.
        validate_alias_rules(&aliases)?;
        // Construction. The runtime path validates separately, in
        // `add_connection`'s commit closure and in `preview` — the check has to
        // run wherever a rule enters the set because two spellings of one
        // scope tie on rank and `max_by_key` hands the answer to whichever the
        // iterator reaches last.
        // Construction-time rules seed the mutable set. Each gets a fresh id so
        // every row is a uniformly identified connection; the caller-facing
        // config shape (`aliases`) is unchanged.
        let source = AliasSource::Static {
            layer: ConfigLayer::Programmatic,
        };
        let rules = RuleSet {
            aliases: aliases
                .into_iter()
                .map(|(from, to)| AliasRule {
                    id: ConnectionId(fresh_id("alias")),
                    from,
                    to,
                    source: source.clone(),
                    display_name: None,
                    user_metadata: UserMetadata::new(),
                    derived_from: None,
                })
                .collect(),
        };
        let wrapper = AliasWrapper::new(name.to_string(), self.descriptor(), inner, rules);
        // Adopt the backend connections that already exist below (a backend
        // factory seeds a static connection from its own layer config before
        // this wrapper wraps it), deriving hidden alias rules from any that
        // advertise accepted URL spellings. Connections registered
        // AFTER this point flow through the wrapper's own `add_connection`,
        // which carries the matching hook — so each connection is derived
        // from exactly once.
        wrapper.adopt_preexisting_connections(cancel).await?;
        Ok(wrapper)
    }
}

/// Multi-hop virtual→target alias rewriting plus synthesis of live alias
/// roots. Owns credentialless alias
/// connections whose rule state ([`RuleSet`]) is atomically swapped under the
/// write guard of a [`Sequenced`]; mutations broadcast synthesized root-change
/// and connection-change events on the `list_address_roots` /
/// `list_connections` update streams.
///
/// Executor-agnostic, like the rest of [`Layer`]: the connection mutators
/// detach their root-change notification onto a Tokio task when there is a
/// runtime and compute it inline when there is not (see
/// [`AliasWrapper::notify_root_change`]), so driving any slot under
/// `futures::executor::block_on` — as the plugin test layer does — works.
struct AliasWrapper {
    /// Lets a delegated replacement own the wrapper until its reconciliation finishes.
    weak_self: Weak<Self>,
    name: String,
    descriptor: LayerKindDescriptor,
    inner: LayerHandle,
    /// The live rule set, together with the two channels its mutations are
    /// reported on. Readers clone the `Arc` (a cheap snapshot) and drop the
    /// guard immediately — never holding the lock across an await or a stream
    /// yield. Writers swap in a fresh `Arc` under the write guard.
    ///
    /// Binding the state and its channels into one [`Sequenced`] is what makes
    /// the ordering a property of the type rather than of carefully placed
    /// statements. Both orderings here were originally just statements, and
    /// both were broken — the connection one twice, found by review rather than
    /// by the compiler.
    ///
    /// - **Primary (in-guard):** [`ConnectionChange`] for the
    ///   `list_connections` update stream. Cheap enough to compute under the
    ///   guard, so it is sent there and ordered by the lock alone.
    /// - **Deferred (ticketed):** [`RootInfoChange`] for the
    ///   `list_address_roots` update stream. Each delta needs a fresh
    ///   `inner.list_address_roots`, which cannot be awaited under a lock, so
    ///   the mutation stamps a ticket under the guard and the detached task
    ///   waits its turn before sampling (see
    ///   [`AliasWrapper::notify_root_change`]). Ticket order is rule-swap
    ///   order because the stamp happens under the guard.
    ///
    /// Ordering the root deltas is not a nicety: these are `Added`/`Removed`
    /// deltas, and a downstream notification drain applies
    /// them as a plain upsert/delete over a map rather than resnapshotting, so
    /// a trailing stale `Added` would leave that consumer holding a root the
    /// rule set no longer has. Ordering rather than discarding a superseded
    /// task's emission — the obvious cheaper fix — is required because these
    /// are deltas and not full state: with `add(A)` stalled and `add(B)`
    /// overtaking it, B's delta is `Added(B)` alone, so discarding A's leaves a
    /// delta consumer that never hears about A at all. Every ticket must
    /// therefore take its turn, in order; whether it emits anything is
    /// conditional — a ticket whose projection is unchanged emits nothing.
    ///
    /// A stalled notification consequently delays the ones behind it. That is
    /// bounded twice over: by [`INNER_ROOT_REQUERY_TIMEOUT`] on the re-query,
    /// and by the wrapper's `shutdown` token, which drop fires and which is
    /// also handed to `inner` as the re-query's cancel. A delayed delta is a
    /// far smaller problem than a misordered one, which corrupts a consumer's
    /// map permanently. The turn chain is strict — a ticket is released only
    /// by its predecessor retiring — and it still cannot wedge at shutdown,
    /// because dropping the `Sequenced` publishes a closed flag that wakes
    /// every parked ticket and grants it no turn.
    ///
    /// In the shipped broker chain that drain sits BELOW this wrapper and
    /// consumes the `Router`'s `Snapshot`-only stream, so it never sees these
    /// deltas; the exposure is a composition that places it above this wrapper.
    /// The ordering holds for any delta consumer either way — the `Router`'s
    /// own root watcher treats any item as a resync signal and is tolerant
    /// regardless.
    ///
    /// EXCEPTION, deliberate and enumerated: ordering across THIS wrapper's own
    /// emissions is what the type enforces; ordering between them and `inner`'s
    /// stream is not. `list_address_roots` / `list_connections` merge the two
    /// with `futures::stream::select`, and no discipline on this side can
    /// sequence another producer. Consumers key by root/id and tolerate
    /// interleaving ACROSS the two sources.
    rules: Sequenced<
        Arc<RuleSet>,
        broadcast::Sender<ConnectionChange>,
        broadcast::Sender<RootInfoChange>,
    >,
    /// Bounds the lifetime of the detached root-change notifications this
    /// wrapper spawns: cancelled on drop, so a task blocked on a stalled
    /// `inner.list_address_roots` cannot outlive the layer that owns it.
    shutdown: CancellationToken,
    /// The backend connections whose derived rules are being generated right
    /// now, each mapped to whether a removal of that same connection has since
    /// committed.
    ///
    /// Derivation spans awaits: the delegated `add_connection` returns, then
    /// the wrapper lists `inner`'s connections before committing the generated
    /// rules. A `remove_connection` for that connection inside that window
    /// runs its withdrawal against a rule set the derived rules are not in
    /// yet, so it withdraws nothing — and the install behind it then commits
    /// rules for a connection that no longer exists, dangling until the same
    /// connection happens to re-register. The withdrawal marks the entry
    /// instead, and the install re-reads the mark, both from inside their own
    /// `rules.commit` closures: whichever order the rule-set guard grants,
    /// the loser sees the winner's effect.
    ///
    /// An entry lives only for the span of one derivation, so this never
    /// accumulates. Taken either while no rule-set guard is held or from
    /// inside a commit closure, never the reverse, so the two locks have one
    /// order and cannot deadlock.
    derivations: Mutex<HashMap<String, bool>>,
    /// Serializes this wrapper's own rule mutations end to end.
    ///
    /// [`Sequenced`] already makes each individual swap atomic, which is
    /// enough while a mutation IS its commit. The explicit-alias add is not:
    /// it prechecks, then evicts inner derived copies across an await, then
    /// commits — and the commit re-runs the rejections authoritatively, so a
    /// mutation landing in between can make it reject after the eviction has
    /// already deleted rows. A derived copy regenerates only when its backend
    /// connection re-registers, so that would leave a refused add having
    /// permanently changed live routing. Holding this across the whole
    /// sequence makes the precheck's answer still true at the commit.
    ///
    /// Delegated replacement holds this from the inner swap through the
    /// derived-rule handoff. An overlapping replacement must not skip its
    /// spelling because an earlier incumbent still owns the local rule.
    ///
    /// Async, because it is held across the eviction's inner calls — bounded
    /// by [`INNER_CONNECTION_SCAN_TIMEOUT`]. Acquired only by this wrapper's
    /// own mutation paths and never while a rule guard is held, and the
    /// eviction it covers calls strictly downward into `inner`, so there is no
    /// cycle to deadlock on.
    mutations: tokio::sync::Mutex<()>,
}

/// The `ConnectionKey` a backend row's derived rules are owned by, and the
/// key this wrapper's removals will arrive under. `owning_target` is the
/// authoritative half when the row declares it; otherwise the target the
/// registration was addressed to.
fn derived_owner(connection: &Connection, requested_target: &str) -> ConnectionKey {
    ConnectionKey {
        target: connection
            .owning_target
            .clone()
            .unwrap_or_else(|| requested_target.to_string()),
        id: connection.id.clone(),
    }
}

/// The in-flight-derivation table's key: the same `target/id` spelling the
/// provenance metadata ([`ALIAS_DERIVED_FROM_KEY`]) uses.
fn derivation_key(owner: &ConnectionKey) -> String {
    format!("{}/{}", owner.target, owner.id.0)
}

/// Holds one derivation's entry in [`AliasWrapper::derivations`] open, and
/// drops it however the derivation ends. Handed out by
/// [`AliasWrapper::begin_derivation`].
struct DerivationGuard<'a> {
    wrapper: &'a AliasWrapper,
    key: String,
}

impl Drop for DerivationGuard<'_> {
    fn drop(&mut self) {
        self.wrapper.derivations.lock().remove(&self.key);
    }
}

impl Drop for AliasWrapper {
    fn drop(&mut self) {
        self.shutdown.cancel();
    }
}

/// The outcome of [`AliasWrapper::resolve`]: the address to dispatch and the
/// alias hops applied to reach it (empty when no rewrite applied), which the
/// response side replays in reverse ([`Projection`]/[`project_back`]) to
/// map returned addresses back to the caller's space.
struct ResolvedAddress {
    address: Url,
    hops: Vec<(Url, Url)>,
    /// The [`AliasSource`] of the FIRST applied hop's rule, captured by
    /// [`AliasWrapper::resolve`] from the same rule snapshot it walked, so
    /// `root_info_for` stamps the caller-facing root without a second lock +
    /// rescan (which could also observe a different rule under concurrent
    /// replacement). `None` when no rewrite applied, or if the rule vanished
    /// between the walk and the source lookup within the same snapshot.
    first_hop_source: Option<AliasSource>,
    /// Whether the first applied hop is an automatically derived backend
    /// spelling. Direct root introspection preserves its hidden presentation.
    first_hop_derived: bool,
}

impl AliasWrapper {
    fn new(
        name: String,
        descriptor: LayerKindDescriptor,
        inner: LayerHandle,
        rules: RuleSet,
    ) -> Arc<Self> {
        Arc::new_cyclic(|weak_self| Self {
            weak_self: weak_self.clone(),
            name,
            descriptor,
            inner,
            // Connection changes are the in-guard channel, root changes the
            // deferred one; see the `rules` field.
            rules: Sequenced::broadcast(Arc::new(rules), 16, 16),
            shutdown: CancellationToken::new(),
            derivations: Mutex::new(HashMap::new()),
            mutations: tokio::sync::Mutex::new(()),
        })
    }

    /// Keep the inner mutation and its derived rules on the same owned task.
    async fn replace_and_reconcile(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let incumbent_key = request.input.key.clone();
        let requested_target = incumbent_key.target.clone();
        // Keep retained spellings stable through derivation, including when
        // another replacement targets this call's successor.
        let mutation = self.mutations.lock().await;
        bail_if_cancelled(&cancel)?;
        let connection = self
            .inner
            .replace_connection(request, cancel.clone())
            .await?;
        // Retarget retained spellings before any inner scan can suspend: the
        // incumbent's backend root has already retired at the inner commit.
        let owner = derived_owner(&connection, &requested_target);
        self.handoff_derived_rules(&connection, &owner, &incumbent_key, false, &mutation)
            .await?;
        self.derive_for_registered(
            &connection,
            &requested_target,
            cancel,
            Some(&incumbent_key),
            Some(mutation),
        )
        .await?;
        Ok(connection)
    }

    /// Open the in-flight window for `owner`'s derivation, before the first
    /// await a concurrent removal could land in. The returned guard closes it
    /// on drop — including on an unwind, so a panicking derivation cannot
    /// strand an entry that a later removal would then mark. See the
    /// `derivations` field.
    fn begin_derivation(&self, owner: &ConnectionKey) -> DerivationGuard<'_> {
        let key = derivation_key(owner);
        self.derivations.lock().insert(key.clone(), false);
        DerivationGuard { wrapper: self, key }
    }

    /// A consistent snapshot of the current rule set (a cheap `Arc` clone). The
    /// read guard is released before returning, so no reader holds the lock
    /// across an await.
    fn current_rules(&self) -> Arc<RuleSet> {
        self.rules.read().clone()
    }

    /// Follow the alias-rule chain via the shared [`walk_chain`]: per-hop
    /// specificity — the walk asks the inner stack for the real root covering
    /// each intermediate address, and a rule applies only when strictly more
    /// specific — bounded by [`MAX_ALIAS_HOPS`] + cycle detection
    /// (`AliasChainTooLong`, unreachable short of a concurrent rule change
    /// thanks to eager validation).
    async fn resolve(
        &self,
        addr: &Url,
        cancel: Option<CancellationToken>,
    ) -> Result<ResolvedAddress> {
        let rules = self.current_rules();
        // NOTE: `alias_pairs` clones a fresh `Vec` per dispatch. The rule set
        // is atomically swapped under an `RwLock`, so
        // a cache would need its own invalidation keyed to the swap; deferred as
        // a straightforward-but-not-trivial follow-up (the clones are small).
        self.walk_chain_async(&rules, addr, Lookup::Settled, cancel)
            .await
    }

    /// The inner layer's root for `url`, looked up as `lookup` says.
    async fn inner_root_info(
        &self,
        url: &Url,
        cx: &Extensions,
        lookup: Lookup,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        if lookup == Lookup::NoWait
            && let Some(answer) = self.inner.root_info_for_cached(url, cx)
        {
            return answer;
        }
        self.inner.root_info_for(url, cx, cancel).await
    }

    /// Async twin of the synchronous [`walk_chain`]: identical per-hop
    /// specificity / cap / cycle semantics, but the per-hop real-root probe
    /// awaits the now-async `inner.root_info_for` (forwarding `cancel`) rather
    /// than calling a synchronous closure. Separate from `walk_chain` because
    /// that one also backs synchronous callers (`chain_terminal`,
    /// `validate_alias_rules`) that must stay sync — those run inside sync
    /// stream-projection closures where awaiting is impossible.
    ///
    /// THE shared walk for every awaiting caller — data dispatch
    /// ([`Self::resolve`]), auth delegation ([`Self::resolve_auth_delegation`]), and connection
    /// ownership
    /// ([`Layer::owning_target_for`]) — so the load-bearing per-hop specificity
    /// rule cannot drift between them. Data dispatch probes with
    /// [`Lookup::Settled`]; the connection callers probe with
    /// [`Lookup::NoWait`], since the connection they manage may be what a
    /// held lookup waits for.
    ///
    /// A probe cancelled by the caller's token ends the walk as cancelled,
    /// never as an uncovered hop that rewrites the address.
    async fn walk_chain_async(
        &self,
        rules: &RuleSet,
        addr: &Url,
        probe: Lookup,
        cancel: Option<CancellationToken>,
    ) -> Result<ResolvedAddress> {
        // The caller's own address decides this, once: every hop carries the
        // same query forward, so a rule that may not answer the address may
        // not answer anything it rewrites to either.
        let pairs = rules.alias_pairs_for(addr);
        let mut current = addr.clone();
        let mut hops: Vec<(Url, Url)> = Vec::new();
        let mut seen: HashSet<String> = HashSet::new();
        while let Some((from, to)) = longest_matching_rule(&pairs, &current) {
            let (from, to) = (from.clone(), to.clone());
            // The covering real root's `Specificity`; a reported root that does
            // not actually cover the address (or no resolvable route at all)
            // lets the rule apply. A real root at least as specific as the rule
            // interrupts the alias chain at this hop.
            let covered = match self
                .inner_root_info(&current, &Extensions::new(), probe, cancel.clone())
                .await
            {
                Ok(info) if address::root_covers(&info, &current) => {
                    Specificity::of(&info.root) >= Specificity::of(&from)
                }
                Err(error) if error.code() == ErrorCode::Cancelled => return Err(error),
                _ => false,
            };
            if covered {
                break;
            }
            if hops.len() == MAX_ALIAS_HOPS {
                return Err(Error::new(
                    ErrorCode::AliasChainTooLong,
                    format!(
                        "alias chain from `{}` exceeds the {MAX_ALIAS_HOPS}-hop cap",
                        RedactedUrl(addr)
                    ),
                ));
            }
            if !seen.insert(current.as_str().to_string()) {
                return Err(Error::new(
                    ErrorCode::AliasChainTooLong,
                    format!("alias chain from `{}` cycles", RedactedUrl(addr)),
                ));
            }
            current = address::replace_prefix(&current, &from, &to)?;
            hops.push((from, to));
        }
        Ok(Self::stamp_first_hop(
            rules,
            ResolvedAddress {
                address: current,
                hops,
                first_hop_source: None,
                first_hop_derived: false,
            },
        ))
    }

    fn project_root_info(
        resolved: &ResolvedAddress,
        inner_info: Result<RootInfo>,
    ) -> Result<RootInfo> {
        // Not rewritten — no matching alias, or one outweighed by a more
        // specific real route. Alias is a transform, so preserve the child's
        // presentation metadata unchanged.
        let Some((from, to)) = resolved.hops.first() else {
            return inner_info;
        };
        // Rewritten: present the caller-facing alias root of the FIRST hop +
        // `Alias` source/state. `list_address_roots` advertises aliases only
        // when their terminal is `Live`; a direct query still reports a bare,
        // `Dangling` alias root for `NoRoute` from the inner stack so operators
        // can diagnose an unresolved local alias.
        let (mut info, state) = match inner_info {
            Ok(mut info) => {
                let state = match info.alias_state.as_ref() {
                    Some(state) if !matches!(state, AliasState::Live) => state.clone(),
                    _ => AliasState::Live,
                };
                if !matches!(state, AliasState::Live)
                    || !ovstorage_layer::is_unscoped_file_root(&info)
                {
                    info.user_metadata
                        .remove(ovstorage_layer::UNSCOPED_FILE_ROOT_METADATA_KEY);
                }
                (info, state)
            }
            Err(error) if error.code() == ErrorCode::NoRoute => {
                (bare_alias_root(from), AliasState::Dangling)
            }
            Err(error) => return Err(error),
        };
        info.root = from.clone();
        info.source = RouteSource::Alias {
            to: to.clone(),
            // Threaded from `resolve`; falls back to `Static
            // { Programmatic }` only if the rule vanished within the snapshot.
            alias_source: resolved
                .first_hop_source
                .clone()
                .unwrap_or(AliasSource::Static {
                    layer: ConfigLayer::Programmatic,
                }),
        };
        info.alias_state = Some(state);
        // Derived spellings are addressable aliases with hidden presentation.
        // Authored aliases remain caller-facing mounts unless a `hide` wrapper
        // above this layer changes their presentation.
        info.visibility = if resolved.first_hop_derived {
            AddressVisibility::Hidden
        } else {
            AddressVisibility::Visible
        };
        info.visible = !resolved.first_hop_derived;
        Ok(info)
    }

    fn stamp_first_hop(rules: &RuleSet, mut resolved: ResolvedAddress) -> ResolvedAddress {
        // Capture the first applied hop's source from the SAME snapshot
        // so `root_info_for` needn't re-lock and re-scan the rules.
        if let Some((from, to)) = resolved.hops.first()
            && let Some(rule) = rules
                .aliases
                .iter()
                .find(|rule| &rule.from == from && &rule.to == to)
        {
            resolved.first_hop_source = Some(rule.source.clone());
            resolved.first_hop_derived = rule.derived_from.is_some();
        }
        resolved
    }

    /// Start the post-commit advertised-root delta as owned background
    /// bookkeeping, so the mutation that committed the rule swap returns as
    /// soon as it has committed.
    ///
    /// The delta needs a fresh `inner.list_address_roots`, and `inner` may reach
    /// remote I/O — awaiting that on the mutating caller's future would let a
    /// stalled inner layer hold an already-committed `add_connection` /
    /// `remove_connection` pending. The task owns everything it touches (cloned
    /// `inner` handle, broadcast sender, both rule snapshots) and is bounded by
    /// the wrapper's `shutdown` token, which drop cancels.
    /// `deferred` is the ticket the mutation stamped under the rule write
    /// guard: detaching the WORK must not detach its ORDER. A stalled `add(A)`
    /// that finishes after the `remove(A)` which followed it would otherwise
    /// emit a trailing `Added(A)`, leaving a delta consumer holding a root no
    /// rule backs.
    ///
    /// Detaching requires a Tokio runtime, and [`Layer`] does not: the plugin
    /// test harness drives these slots under `futures::executor::block_on`. So
    /// when there is no runtime the delta is computed INLINE instead of
    /// panicking in a trait implementation. Inline is only a latency
    /// difference, never a correctness one — with no runtime there are no
    /// concurrent tasks to order against, and every ticket retires before its
    /// mutation returns.
    async fn notify_root_change(
        &self,
        deferred: Deferred<broadcast::Sender<RootInfoChange>>,
        old: Arc<RuleSet>,
        new: Arc<RuleSet>,
    ) {
        let inner = self.inner.clone();
        let shutdown = self.shutdown.clone();
        if tokio::runtime::Handle::try_current().is_err() {
            // No runtime: no `tokio::spawn`, and no `tokio::time::timeout`
            // either — hence the `None` budget. Nothing else is waiting on this
            // ticket, and the caller asked for a blocking executor.
            Self::broadcast_root_delta(inner, old, new, shutdown, deferred, None).await;
            return;
        }
        tokio::spawn(async move {
            // The ticket moves into the delta future below, so the shutdown
            // branch retires it by dropping that future — whether it is still
            // parked waiting its turn or already holding one.
            //
            // The token is also handed to `inner` as the re-query's cancel, so a
            // cooperative layer aborts promptly; the select is the backstop for
            // one that ignores it, guaranteeing the task ends at drop.
            tokio::select! {
                biased;
                _ = shutdown.cancelled() => {}
                () = Self::broadcast_root_delta(
                    inner,
                    old,
                    new,
                    shutdown.clone(),
                    deferred,
                    Some(INNER_ROOT_REQUERY_TIMEOUT),
                ) => {}
            }
        });
    }

    /// Compute what the rule change from `old` → `new` does to the advertised
    /// root set (both projected against `inner`'s current roots via the same
    /// [`project_advertised_roots`] the snapshot uses) and broadcast the delta.
    /// Re-querying `inner` here (rather than tracking its roots) folds in chain
    /// interactions, so a distant alias flipping Live↔Dangling appears in the
    /// update stream. Nothing is emitted when the projection is unchanged.
    ///
    /// Takes owned state rather than `&self` because it runs detached; see
    /// [`AliasWrapper::notify_root_change`].
    async fn broadcast_root_delta(
        inner: LayerHandle,
        old: Arc<RuleSet>,
        new: Arc<RuleSet>,
        cancel: CancellationToken,
        deferred: Deferred<broadcast::Sender<RootInfoChange>>,
        budget: Option<std::time::Duration>,
    ) {
        // Best-effort re-query of the committed state. A cancelled, failed, or
        // TIMED-OUT re-query degrades to the resync nudge below.
        //
        // The budget matters because the emissions are ordered: `cancel` is the
        // wrapper's lifetime token, so an inner layer that neither answers nor
        // errors — a broker-client child on a TCP connection that blackholes,
        // say — would park this ticket until the wrapper drops, and every ticket
        // behind it waits with it. Bounding the re-query turns "no alias
        // notification for the rest of the process" into one late nudge.
        //
        // `None` is the no-runtime path, which has no timer to arm and, being
        // inline, no other ticket waiting behind it.
        //
        // The query gets its OWN token, a child of the wrapper's, and the
        // timeout cancels it explicitly. Dropping the future is not enough:
        // that unwinds the Rust side only, and for a `ForeignVtableLayer` child
        // the plugin's task and its `user_data` allocation live until the FFI
        // operation finishes on its own. Against a blackholed plugin, relying
        // on drop would leak one foreign operation per alias mutation — exactly
        // the unbounded growth this budget exists to prevent. Cancelling the
        // token is the only signal that crosses the ABI. `route_catch_up` does
        // the same thing for the same reason.
        // The turn is taken BEFORE the re-query, not just before the sends.
        // Ordering the emissions alone is not enough: each notification samples
        // `inner` for itself, so a stalled ticket's sample can be NEWER than the
        // sample of a ticket behind it and still be published first. The two
        // deltas then do not telescope — one is computed against a view of
        // `inner` the other has already superseded — and the drain above this
        // wrapper applies them as upsert/delete without resnapshotting, so it
        // converges on the stale view. Nothing repairs that: an aliased root
        // exists only in this wrapper's projection, so `inner`'s own stream
        // carries no correction for its Live/Dangling state, and an
        // `updates: false` inner has no stream at all.
        //
        // The cost is that a slow re-query delays the notifications behind it
        // rather than overlapping with them. That is the right trade here:
        // every one of these is detached background work with no caller waiting
        // on it, the re-query is bounded by `budget`, and in the case where
        // serializing actually costs something — a wedged `inner` — every
        // ticket emits the same resync nudge, which the first one has already
        // told the consumer to act on.
        let Some(turn) = deferred.take().await else {
            // The wrapper is gone: no turn is granted, and nothing is left
            // listening on a stream it owned.
            return;
        };
        let query_cancel = cancel.child_token();
        let cx = Extensions::new();
        let query = inner.list_address_roots(&cx, Some(query_cancel.clone()));
        let queried = match budget {
            Some(budget) => match tokio::time::timeout(budget, query).await {
                Ok(result) => result,
                Err(_) => {
                    query_cancel.cancel();
                    Err(Error::new(
                        ErrorCode::DeadlineExceeded,
                        format!(
                            "the inner layer did not answer list_address_roots within {budget:?}"
                        ),
                    ))
                }
            },
            None => query.await,
        };
        let inner_roots = match queried {
            Ok((inner_snapshot, _)) => inner_snapshot.roots,
            Err(error) => {
                // A transient inner failure must not leave subscribers silently
                // stale. We can't compute the precise delta without inner's
                // roots, so we log and broadcast a resync nudge (an empty
                // `Updated`): consumers treat any stream item as a signal to
                // re-query `list_address_roots` — the `Router`'s root watcher
                // does exactly this, and `notification_drain` routes an empty
                // `Updated` to its resnapshot+resubscribe path
                // (`is_resync_nudge`) rather than through the delta-applying
                // `apply_root_change`, which would no-op on an empty payload. So
                // the projection re-converges rather than being pinned to a
                // stale view until the next mutation.
                tracing::warn!(
                    error = %error,
                    "alias wrapper: inner list_address_roots failed during \
                     root-change notification; emitting resync nudge",
                );
                turn.send(RootInfoChange::Updated(Vec::new()));
                return;
            }
        };
        let before = project_advertised_roots(&old.alias_projection(), inner_roots.clone());
        let after = project_advertised_roots(&new.alias_projection(), inner_roots);
        let added: Vec<RootInfo> = after
            .iter()
            .filter(|root| !before.iter().any(|prev| prev.root == root.root))
            .cloned()
            .collect();
        let removed: Vec<RootInfo> = before
            .iter()
            .filter(|prev| !after.iter().any(|root| root.root == prev.root))
            .cloned()
            .collect();
        let updated: Vec<RootInfo> = after
            .iter()
            .filter(|root| {
                before
                    .iter()
                    .any(|prev| prev.root == root.root && prev != *root)
            })
            .cloned()
            .collect();
        // One `send_all` rather than three `send`s: these three events are one
        // delta. Sending them separately would re-admit per event, so the
        // wrapper could drop between two of them and a subscriber would see the
        // additions without the removals — a state the committed rule set never
        // had, which an upsert/delete consumer has nothing to correct with. The
        // turn is consumed by publishing, so that is the only shape available
        // here rather than the one this call site is asked to remember.
        // Nothing is emitted when the projection is unchanged.
        turn.send_all(
            [
                (!added.is_empty()).then_some(RootInfoChange::Added(added)),
                (!removed.is_empty()).then_some(RootInfoChange::Removed(removed)),
                (!updated.is_empty()).then_some(RootInfoChange::Updated(updated)),
            ]
            .into_iter()
            .flatten(),
        );
    }

    /// One-shot adoption of the backend connections that already exist below
    /// this wrapper when it is built — the config-as-Stack path, where a
    /// backend factory seeds a static connection from its own layer config
    /// and no `add_connection` ever crosses this wrapper for it. Runs once
    /// from `create_wrapper`; everything registered later flows through the
    /// delegated `add_connection` hook instead, so a connection is derived
    /// from exactly once.
    ///
    /// Best-effort like the rest of derivation: an inner layer that cannot
    /// list its connections costs the generated aliases, never the build.
    /// `inner.list_connections` for the derived-alias paths: bounded by
    /// [`INNER_CONNECTION_SCAN_TIMEOUT`] and scoped to a child token, so an
    /// unresponsive inner layer costs a bounded wait rather than an unbounded
    /// one. The child token is cancelled on expiry, so a cooperative layer
    /// stops working on a request nobody is waiting for any more.
    ///
    /// The budget is dropped when there is no Tokio runtime — `Layer` does not
    /// require one, and the plugin test harness drives these slots under
    /// `futures::executor::block_on`, where `tokio::time::timeout` would panic.
    /// A caller that supplied no runtime chose an unbounded wait, the same way
    /// the root-change notification treats that case.
    async fn scan_inner_connections(
        &self,
        cancel: Option<CancellationToken>,
    ) -> Result<Vec<Connection>> {
        let scan_cancel = match &cancel {
            Some(token) => token.child_token(),
            None => CancellationToken::new(),
        };
        let cx = Extensions::new();
        let query = self.inner.list_connections(&cx, Some(scan_cancel.clone()));
        let budget = tokio::runtime::Handle::try_current()
            .is_ok()
            .then_some(INNER_CONNECTION_SCAN_TIMEOUT);
        let queried = match budget {
            Some(budget) => match tokio::time::timeout(budget, query).await {
                Ok(result) => result,
                Err(_) => {
                    scan_cancel.cancel();
                    Err(Error::new(
                        ErrorCode::DeadlineExceeded,
                        format!(
                            "the inner layer did not answer list_connections within {budget:?}"
                        ),
                    ))
                }
            },
            None => query.await,
        };
        queried.map(|(snapshot, _updates)| snapshot.connections)
    }

    async fn derive_for_registered(
        &self,
        connection: &Connection,
        requested_target: &str,
        cancel: Option<CancellationToken>,
        incumbent: Option<&ConnectionKey>,
        mutation: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) -> Result<()> {
        // A backend row advertising accepted URL spellings gets its
        // hidden derived alias rules installed here, on the registration
        // that produced it. After the delegate returned — the
        // registration is committed and its row is the source of truth
        // for the addresses the rules rewrite onto. Additions derive
        // best-effort; replacements report incomplete reconciliation without
        // unwinding the committed backend connection.
        // Skipped entirely (empty inner-rows degradation included) for a
        // row that carries no spellings, so ordinary registrations pay no
        // extra inner listing.
        if connection
            .user_metadata
            .contains_key(ACCEPTED_URL_SPELLINGS_KEY)
        {
            // Opened BEFORE the inner listing, because that await is the
            // window a `remove_connection` for this very connection can
            // land in — and a removal there finds no derived rules to
            // withdraw. See the `derivations` field.
            let owner = derived_owner(connection, requested_target);
            let _derivation = self.begin_derivation(&owner);
            // Bounded: the registration below has already committed, so a
            // scan that never answers must not hold this call — and the
            // caller's committed connection — open indefinitely.
            match self.scan_inner_connections(cancel.clone()).await {
                Ok(inner_rows) => {
                    self.install_derived_rules(
                        connection,
                        &owner,
                        &inner_rows,
                        cancel,
                        incumbent,
                        mutation,
                    )
                    .await;
                }
                // FAIL CLOSED. An empty row set means "no inner alias
                // layer owns any of these scopes", and derivation acts on
                // it — but a scan that could not RUN is not that answer,
                // it is the absence of one. Treating the two alike would
                // let a transient inner failure re-derive a scope an inner
                // wrapper owns, changing which rewrite wins until the
                // connection re-registers.
                //
                // An addition stands and can derive on re-registration.
                // Replacement has transferred retained rules to the live
                // successor; a failed scan also withdraws dropped spellings.
                Err(error) => {
                    if let Some(incumbent) = incumbent {
                        let mutation = match mutation {
                            Some(mutation) => mutation,
                            None => self.mutations.lock().await,
                        };
                        self.handoff_derived_rules(connection, &owner, incumbent, true, &mutation)
                            .await?;
                        return Err(Error::new(
                            ErrorCode::CommitAmbiguous,
                            format!(
                                "connection replacement committed, but alias reconciliation \
                                 could not scan inner connections: {}",
                                error.message()
                            ),
                        ));
                    }
                    tracing::warn!(
                        error = %error.message(),
                        target = %owner.target,
                        id = %owner.id.0,
                        "alias wrapper could not scan inner connections \
                         for already-owned scopes; deriving no aliases for \
                         this registration and retaining existing rules"
                    );
                }
            }
        } else if let Some(incumbent) = incumbent {
            self.withdraw_derived_rules(incumbent, mutation).await;
        }
        Ok(())
    }

    /// Transfer known scopes as soon as the inner replacement commits. The
    /// successor row can update existing rules, but does not establish whether
    /// an inner wrapper already owns a new scope. Dropped spellings stay until
    /// the scan admits new ones, or are withdrawn when that scan fails.
    async fn handoff_derived_rules(
        &self,
        connection: &Connection,
        owner: &ConnectionKey,
        incumbent: &ConnectionKey,
        retire_missing: bool,
        _mutation: &tokio::sync::MutexGuard<'_, ()>,
    ) -> Result<()> {
        let successors = derived_rules_from_connection(connection, owner);
        let committed = self.rules.commit(|rules, commit| {
            if let Some(removed) = self.derivations.lock().get_mut(&derivation_key(incumbent)) {
                *removed = true;
            }
            let old: Arc<RuleSet> = rules.clone();
            let mut candidate = (*old).clone();
            let mut updated = Vec::new();
            let mut removed = Vec::new();
            candidate.aliases.retain_mut(|rule| {
                if rule.derived_from.as_ref() != Some(incumbent) {
                    return true;
                }
                let scope = ovstorage_layer::node_key(&rule.from);
                if let Some(successor) = successors
                    .iter()
                    .find(|successor| ovstorage_layer::node_key(&successor.from) == scope)
                {
                    rule.derived_from = Some(owner.clone());
                    rule.to = successor.to.clone();
                    rule.source = successor.source.clone();
                    updated.push(rule.clone());
                    true
                } else if retire_missing {
                    removed.push(rule.id.clone());
                    false
                } else {
                    true
                }
            });
            if updated.is_empty() && removed.is_empty() {
                return None;
            }
            let reconciled = match validate_alias_rules(&candidate.alias_pairs()) {
                Ok(()) => true,
                Err(error) => {
                    // Preserve validity when withdrawal exposes an authored cycle
                    // or retargeting closes one. Ownership still passes to the
                    // successor, and the caller reports incomplete reconciliation.
                    tracing::warn!(
                        error = %error.message(),
                        target = %owner.target,
                        id = %owner.id.0,
                        "could not reconcile retained aliases after replacement; \
                         transferring ownership while retaining the existing rewrites"
                    );
                    candidate = (*old).clone();
                    updated.clear();
                    removed.clear();
                    for rule in &mut candidate.aliases {
                        if rule.derived_from.as_ref() == Some(incumbent) {
                            rule.derived_from = Some(owner.clone());
                            updated.push(rule.clone());
                        }
                    }
                    false
                }
            };
            let new = Arc::new(candidate);
            *rules = Arc::clone(&new);
            for rule in &updated {
                commit.send(ConnectionChange::Updated(alias_connection(
                    rule, &self.name,
                )));
            }
            for id in removed {
                commit.send(ConnectionChange::Removed { id });
            }
            Some((old, new, commit.defer(), reconciled))
        });
        if let Some((old, new, deferred, reconciled)) = committed {
            self.notify_root_change(deferred, old, new).await;
            if !reconciled {
                return Err(Error::new(
                    ErrorCode::CommitAmbiguous,
                    "connection replacement committed, but retained alias rewrites \
                     could not be reconciled",
                ));
            }
        }
        Ok(())
    }

    async fn adopt_preexisting_connections(&self, cancel: Option<CancellationToken>) -> Result<()> {
        // The update stream is dropped: later registrations cross this
        // wrapper's own vtable, which is the hook that covers them.
        let connections = match self.scan_inner_connections(cancel.clone()).await {
            Ok(connections) => connections,
            // A cancelled BUILD is not a degraded build. Everything else here
            // is best-effort — generation is a convenience and must never cost
            // the wrapper — but returning `Ok` from a build whose token fired
            // would hand back a partially-configured wrapper under the
            // contract that says a cancelled build fails, and the caller has
            // no way to tell the two apart. So this one error is propagated
            // and the rest still degrade to "no rules derived".
            Err(error) if error.code() == ErrorCode::Cancelled => return Err(error),
            Err(error) => {
                tracing::debug!(
                    error = %error.message(),
                    "alias wrapper could not scan inner connections for \
                     accepted URL spellings; no alias rules derived for \
                     pre-existing connections"
                );
                return Ok(());
            }
        };
        for connection in &connections {
            if !connection
                .user_metadata
                .contains_key(ACCEPTED_URL_SPELLINGS_KEY)
            {
                continue;
            }
            let Some(target) = connection.owning_target.as_deref() else {
                // Without an owning target there is no `ConnectionKey` a
                // removal could ever arrive under, so a rule derived here
                // would be unwithdrawable.
                tracing::warn!(
                    id = %connection.id.0,
                    "connection advertises accepted URL spellings but no \
                     owning target; no alias rules derived"
                );
                continue;
            };
            let owner = derived_owner(connection, target);
            let _derivation = self.begin_derivation(&owner);
            self.install_derived_rules(
                connection,
                &owner,
                &connections,
                cancel.clone(),
                None,
                None,
            )
            .await;
            // Checked per adopted connection rather than once at the end: the
            // installs above are awaits too, so a token that fires partway
            // through leaves the wrapper half-adopted, which is the state the
            // build contract says must not be handed back as success.
            bail_if_cancelled(&cancel)?;
        }
        Ok(())
    }

    /// Install the hidden derived rules for a backend connection that just
    /// registered through this wrapper (or was adopted by the build-time
    /// scan). Infallible by design — generation is a convenience and must
    /// never fail or unwind the registration it rides on — so every refused
    /// spelling degrades to a warning: a scope some existing rule already
    /// covers is skipped (explicit rules and first-registered connections
    /// win), and a spelling that would break chain validity is skipped
    /// individually rather than poisoning its siblings.
    ///
    /// **Stacked alias wrappers install each derived rule exactly once, at the
    /// innermost wrapper.** A registration delegates through every wrapper on
    /// the path (innermost hook first), and the build-time scan runs bottom-up,
    /// so by the time an OUTER wrapper derives, any inner alias layer that owns
    /// the scope already lists an alias-kind row on it — the `inner_rows`
    /// pre-filter below skips those spellings. Without it every wrapper
    /// installed its own copy: the extra copies could never fire (the inner
    /// wrapper's synthesized alias root covers the scope at equal specificity,
    /// which interrupts the outer chain), but they defeated eviction — an
    /// explicit rule evicted only the local copy while the surviving inner copy
    /// kept answering, routing past the operator's rewrite. The pre-filter keys
    /// on inner alias-kind rows rather than `root_info_for` because connection
    /// ownership is the authoritative answer even when a route is unavailable.
    ///
    /// **A local EXPLICIT rule on a candidate's scope evicts downstream too.**
    /// The registration can arrive with the operator's rule already in place —
    /// added at runtime before the backend connected, or seeded from this
    /// wrapper's own `aliases` TOML (wrappers build bottom-up, so an inner
    /// wrapper has already derived by the time this one adopts). In both
    /// orderings the inner derived copy would cover the scope at equal
    /// specificity and silently defeat the rule, exactly as an
    /// after-the-fact copy would — so those scopes are not only skipped here,
    /// they get the same post-commit [`Self::evict_downstream_derived`] the
    /// explicit-rule-added-later path runs.
    ///
    /// `inner_rows` is a snapshot of the inner graph's connections, supplied by
    /// the caller so the adoption scan's one listing serves both its own loop
    /// and every pre-filter. An empty slice means "no inner alias layer owns
    /// any of these scopes" — a real answer, and the correct one when the
    /// inner graph genuinely has no alias rows.
    ///
    /// It does NOT mean "the scan failed". Both callers withhold derivation
    /// entirely on a failed scan rather than passing an empty slice, because
    /// the pre-filter below is what keeps this wrapper from re-deriving a
    /// scope an inner wrapper owns, and an absent answer is not evidence that
    /// nobody owns it.
    async fn install_derived_rules(
        &self,
        connection: &Connection,
        owner: &ConnectionKey,
        inner_rows: &[Connection],
        cancel: Option<CancellationToken>,
        incumbent: Option<&ConnectionKey>,
        mutation: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) {
        let mut candidates = derived_rules_from_connection(connection, owner);
        if candidates.is_empty() && incumbent.is_none() {
            return;
        }
        // Scopes one of THIS wrapper's explicit rules already owns: the
        // operator's rewrite predates the registration, so nothing is derived
        // for them anywhere — not here, and not at an inner wrapper that
        // derived before this call (evicted below, after the commit).
        let local = self.current_rules();
        let mut takeover_scopes: Vec<Url> = Vec::new();
        candidates.retain(|rule| {
            let scope = ovstorage_layer::node_key(&rule.from);
            let taken = local.aliases.iter().any(|existing| {
                existing.derived_from.is_none()
                    && ovstorage_layer::node_key(&existing.from) == scope
            });
            if taken {
                tracing::debug!(
                    scope = %origin_only(&rule.from),
                    target = %owner.target,
                    id = %owner.id.0,
                    "an explicit rule here already owns this scope; not \
                     deriving, and evicting any inner derived copy"
                );
                takeover_scopes.push(rule.from.clone());
            }
            !taken
        });
        // Scopes an inner alias layer already owns (an explicit or derived
        // alias rule).
        let owned: Vec<&Url> = inner_rows
            .iter()
            .filter(|row| row.backend_kind == ALIAS_KIND)
            .filter_map(|row| row.current_addresses.first())
            .collect();
        candidates.retain(|rule| {
            let scope = ovstorage_layer::node_key(&rule.from);
            let keep = !owned
                .iter()
                .any(|address| ovstorage_layer::node_key(address) == scope);
            if !keep {
                tracing::debug!(
                    scope = %origin_only(&rule.from),
                    target = %owner.target,
                    id = %owner.id.0,
                    "an inner alias layer already owns this scope; \
                     not deriving a second copy"
                );
            }
            keep
        });
        self.install_candidates(candidates, owner, incumbent, mutation)
            .await;
        // Best-effort HERE, unlike the explicit-add path: derivation rides on a
        // registration that already committed and has no caller of its own to
        // report to, and the operator's rule is already winning locally. The
        // warning inside names the scopes.
        let _ = self
            .evict_downstream_derived(&takeover_scopes, cancel)
            .await;
    }

    /// The commit half of [`Self::install_derived_rules`]: same discipline as
    /// `add_connection`'s local arm — dedup + validation + swap + sends are
    /// one critical section, and the root delta is ticketed under the guard.
    async fn install_candidates(
        &self,
        mut candidates: Vec<AliasRule>,
        owner: &ConnectionKey,
        incumbent: Option<&ConnectionKey>,
        mutation: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) {
        if candidates.is_empty() && incumbent.is_none() {
            return;
        }
        let key = derivation_key(owner);
        // Derived installs take the same serialization: they are rule
        // mutations too, and one landing inside an explicit add's sequence
        // could invalidate the candidate it already evicted for.
        let mutation = match mutation {
            Some(mutation) => mutation,
            None => self.mutations.lock().await,
        };
        let committed = self.rules.commit(|rules, commit| {
            if let Some(incumbent) = incumbent
                && let Some(removed) = self.derivations.lock().get_mut(&derivation_key(incumbent))
            {
                *removed = true;
            }
            // Read under the same guard that serializes the withdrawal's own
            // commit: a removal of this connection that got there first has
            // already set the mark, and these rules would be born orphaned.
            if self.derivations.lock().get(&key).copied() == Some(true) {
                tracing::debug!(
                    target = %owner.target,
                    id = %owner.id.0,
                    "the connection was removed while its aliases were being \
                     derived; installing none"
                );
                candidates.clear();
            }
            let old: Arc<RuleSet> = rules.clone();
            let mut candidate = (*old).clone();
            // Retained spellings already belong to the successor. Admit new
            // scopes and retire the incumbent's remaining rules together.
            let mut removed = Vec::new();
            if let Some(incumbent) = incumbent {
                candidate.aliases.retain(|rule| {
                    if rule.derived_from.as_ref() == Some(incumbent) {
                        removed.push(rule.id.clone());
                        false
                    } else {
                        true
                    }
                });
            }
            let mut installed: Vec<AliasRule> = Vec::new();
            for rule in candidates {
                let scope = ovstorage_layer::node_key(&rule.from);
                if let Some(existing) = candidate
                    .aliases
                    .iter()
                    .find(|existing| ovstorage_layer::node_key(&existing.from) == scope)
                {
                    if incumbent.is_some() && existing.derived_from.as_ref() == Some(owner) {
                        continue;
                    }
                    tracing::warn!(
                        scope = %origin_only(&rule.from),
                        target = %owner.target,
                        id = %owner.id.0,
                        "skipping a derived alias whose scope an existing \
                         rule already covers"
                    );
                    continue;
                }
                candidate.aliases.push(rule.clone());
                if let Err(error) = validate_alias_rules(&candidate.alias_pairs()) {
                    candidate.aliases.pop();
                    tracing::warn!(
                        scope = %origin_only(&rule.from),
                        target = %owner.target,
                        id = %owner.id.0,
                        error = %error.message(),
                        "skipping a derived alias the rule set refuses"
                    );
                    continue;
                }
                installed.push(rule);
            }
            if installed.is_empty() && removed.is_empty() {
                // Nothing changed: no swap, no events, no ticket.
                return None;
            }
            // Removing a shielding rule can expose a cycle. Keep the old
            // rules when the replacement would leave an invalid rule set.
            if incumbent.is_some()
                && let Err(error) = validate_alias_rules(&candidate.alias_pairs())
            {
                tracing::warn!(
                    target = %owner.target,
                    id = %owner.id.0,
                    error = %error.message(),
                    "replacing derived aliases would leave an invalid rule set; \
                     keeping the existing rules"
                );
                return None;
            }
            let new = Arc::new(candidate);
            *rules = Arc::clone(&new);
            for rule in &installed {
                commit.send(ConnectionChange::Added(alias_connection(rule, &self.name)));
            }
            for id in removed {
                commit.send(ConnectionChange::Removed { id });
            }
            Some((old, new, commit.defer()))
        });
        drop(mutation);
        if let Some((old, new, deferred)) = committed {
            self.notify_root_change(deferred, old, new).await;
        }
    }

    /// Withdraw every derived rule keyed to `owner` — the inverse of
    /// [`Self::install_derived_rules`], run after a delegated
    /// `remove_connection` succeeds. Matching is on the full `(target, id)`
    /// key: ids are unique only within an owner, so an id-only match could
    /// withdraw rules derived from a different layer's connection.
    async fn withdraw_derived_rules(
        &self,
        owner: &ConnectionKey,
        mutation: Option<tokio::sync::MutexGuard<'_, ()>>,
    ) {
        let key = derivation_key(owner);
        let mutation = match mutation {
            Some(mutation) => mutation,
            None => self.mutations.lock().await,
        };
        let committed = self.rules.commit(|rules, commit| {
            // Marked under the guard, before anything is read: a derivation
            // for this connection still in flight commits after this one and
            // will see the mark, so the rules it would have installed for a
            // connection that no longer exists are never installed. A
            // derivation that already committed is withdrawn below instead —
            // the two orderings are decided here, not by which task is faster.
            if let Some(removed) = self.derivations.lock().get_mut(&key) {
                *removed = true;
            }
            let old: Arc<RuleSet> = rules.clone();
            let mut candidate = (*old).clone();
            let mut removed: Vec<ConnectionId> = Vec::new();
            candidate.aliases.retain(|rule| {
                if rule.derived_from.as_ref() == Some(owner) {
                    removed.push(rule.id.clone());
                    false
                } else {
                    true
                }
            });
            if removed.is_empty() {
                return None;
            }
            // Mirrors `remove_connection`'s post-remove re-validation: removing
            // a more-specific rule can unmask a cycle it shielded. Unlike
            // there, a caller-facing refusal is not available — the backend
            // connection is already gone — so the safe degradation is to KEEP
            // the derived rules (their connection rows remain `Dangling`, which
            // is a legal state) rather than commit an invalid set. That outcome is
            // an operator-visible one, so it is named in the generated-alias
            // section of `docs/public/configuration.md`: the rows stay listed
            // against a connection that is gone, and removing one by its own
            // id is the way out once the authored cycle is corrected.
            if let Err(error) = validate_alias_rules(&candidate.alias_pairs()) {
                tracing::warn!(
                    target = %owner.target,
                    id = %owner.id.0,
                    error = %error.message(),
                    "withdrawing this connection's derived aliases would \
                     leave an invalid rule set; keeping them as dangling"
                );
                return None;
            }
            let new = Arc::new(candidate);
            *rules = Arc::clone(&new);
            for id in removed {
                commit.send(ConnectionChange::Removed { id });
            }
            Some((old, new, commit.defer()))
        });
        drop(mutation);
        if let Some((old, new, deferred)) = committed {
            self.notify_root_change(deferred, old, new).await;
        }
    }

    /// Evict every DERIVED rule an inner alias layer holds on any of
    /// `scopes` — the cross-wrapper half of "explicit beats derived", run
    /// after this wrapper commits an explicit rule on those scopes. The inner
    /// rows are located by the provenance contract itself
    /// ([`ALIAS_DERIVED_FROM_KEY`] plus the alias row's
    /// `current_addresses[0] = from`) and removed through the ordinary
    /// connection vtable, so intermediate wrappers route the removal by
    /// target name exactly as an operator's own removal would. One inner
    /// listing serves the whole scope set, so a registration that finds
    /// several of its spellings taken over does not re-walk the inner graph
    /// per scope.
    ///
    /// Best-effort, like every other derived-rule action: a failure leaves the
    /// explicit rule installed but shadowed by the surviving inner copy, which
    /// the warning names. Only rows carrying the derived marker are touched —
    /// an inner EXPLICIT rule on the same scope is an operator's own and keeps
    /// the standing stacked-alias semantics (the inner rule wins at equal
    /// specificity).
    async fn evict_downstream_derived(
        &self,
        scopes: &[Url],
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if scopes.is_empty() {
            return Ok(());
        }
        let connections = match self.scan_inner_connections(cancel.clone()).await {
            Ok(connections) => connections,
            Err(error) => {
                // Name the scopes: this warning is the only trace an operator
                // gets that a specific rule of theirs may be silently
                // shadowed by a surviving inner derived copy.
                let named: Vec<String> = scopes.iter().map(origin_only).collect();
                tracing::warn!(
                    scopes = ?named,
                    error = %error.message(),
                    "could not scan inner connections for derived aliases on \
                     these explicitly-owned scopes; an inner derived copy may \
                     shadow the explicit rule"
                );
                // Warned, not failed. A scan failure says nothing about
                // whether a derived copy exists to evict, and the overwhelming
                // majority of stacks have no inner alias layer at all — so
                // failing here would turn an unrelated inner hiccup into a
                // refusal of a purely local address rewrite, and at build time
                // into a failed build. The failure that IS diagnostic is a
                // removal that could not be performed on a row this found:
                // there the shadow is known to exist, and that one is fatal to
                // the add below.
                return Ok(());
            }
        };
        let mut failures = 0usize;
        for row in &connections {
            if row.backend_kind != ALIAS_KIND
                || !row.user_metadata.contains_key(ALIAS_DERIVED_FROM_KEY)
            {
                continue;
            }
            let Some(rule_from) = row.current_addresses.first() else {
                continue;
            };
            let covers = scopes.iter().any(|scope| {
                ovstorage_layer::node_key(scope) == ovstorage_layer::node_key(rule_from)
            });
            if !covers {
                continue;
            }
            let Some(target) = row.owning_target.clone() else {
                continue;
            };
            let key = ConnectionKey {
                target,
                id: row.id.clone(),
            };
            if let Err(error) = self
                .inner
                .remove_connection(Request::new(key.clone()), cancel.clone())
                .await
            {
                failures += 1;
                tracing::warn!(
                    scope = %origin_only(rule_from),
                    target = %key.target,
                    id = %key.id.0,
                    error = %error.message(),
                    "could not evict an inner derived alias on this scope; it \
                     shadows the explicit rule"
                );
            }
        }
        // The loop runs to completion before reporting: one unreachable inner
        // layer must not leave the other scopes' derived copies in place too.
        if failures > 0 {
            return Err(Error::new(
                ErrorCode::Internal,
                format!(
                    "{failures} inner derived alias(es) on an explicitly-owned \
                     scope could not be evicted"
                ),
            ));
        }
        Ok(())
    }

    /// The rejections the commit will apply, run against a snapshot before any
    /// side effect leaves this wrapper.
    ///
    /// Advisory by construction: the commit re-runs them under the write
    /// guard, which is where they are authoritative against a concurrent
    /// mutation. This exists so a rule that is going to be refused does not
    /// first evict an inner derived copy — which regenerates only when its
    /// backend connection re-registers, so evicting for a rule that never
    /// lands costs a spelling until then.
    fn precheck_alias_candidate(&self, id: &ConnectionId, from: &Url, to: &Url) -> Result<()> {
        let rules = self.current_rules();
        if rules.contains_id(id) {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                format!("connection id `{}` already exists", id.0),
            ));
        }
        // Mirrors the commit's own candidate: the local derived copies this
        // rule evicts are dropped first, so a scope a derived rule holds does
        // not read as a duplicate `from`.
        let mut candidate = (*rules).clone();
        evict_derived_duplicates(&mut candidate, from);
        let mut pairs = candidate.alias_pairs();
        pairs.push((from.clone(), to.clone()));
        validate_alias_rules(&pairs)
    }

    /// Preconditions shared by `probe` and `add_connection`, so a green probe
    /// implies a viable add (keeps the duplicate-id check in sync too):
    ///
    /// - the request must be alias-kinded: a mis-kinded request is rejected
    ///   rather than silently reinterpreted as an alias rule; and
    /// - it cannot ask for durable persistence the wrapper does not have:
    ///   alias rules live only in the in-memory [`RuleSet`], so `persist = true`
    ///   would return `Ok` while being silently memory-only — reject it instead.
    fn validate_connection_request(&self, connection: &ConnectionRequest) -> Result<()> {
        if connection.backend_kind != ALIAS_KIND {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "alias connection `backend_kind` must be `{ALIAS_KIND}`, got `{}`",
                    connection.backend_kind
                ),
            ));
        }
        if connection.persist {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "alias connections are in-memory only; `persist = true` is unsupported \
                 (the alias wrapper has no durable storage)",
            ));
        }
        Ok(())
    }

    /// Resolve an alias-keyed auth op to the downstream connection it delegates
    /// to: find the alias rule by id, walk its chain (the same
    /// bounded walk + per-hop specificity as data dispatch via the shared
    /// [`Self::walk_chain_async`]) to
    /// the terminal physical address, and identify the owning connection.
    /// Returns the rule, the backend [`ConnectionKey`] to forward, and the
    /// applied hops (for re-projecting responses back into alias space).
    ///
    /// The backend key's `target` is the **owning Layer instance name** for the
    /// terminal, recovered via [`Layer::owning_target_for`] — connection ops
    /// route by instance name, not descriptor kind, so a backend Layer named
    /// differently from its kind (`s3_prod` of kind `s3`) is reached correctly.
    ///
    /// Edge cases are typed, never silent, and never disclose the resolved
    /// physical terminal to the caller (only the alias's own `from`/`to`, which
    /// the caller already knows): an unknown id is `NotFound`; a
    /// a dangling terminal is `NoRoute`; a terminal served by a
    /// route with no owning connection (a static route) is `PreconditionFailed`.
    async fn resolve_auth_delegation(
        &self,
        key: &ConnectionKey,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthDelegation> {
        let rules = self.current_rules();
        let Some(rule) = rules.aliases.iter().find(|rule| rule.id == key.id).cloned() else {
            return Err(Error::new(ErrorCode::NotFound, "connection does not exist"));
        };
        let resolved = self
            .walk_chain_async(&rules, &rule.from, Lookup::NoWait, cancel.clone())
            .await?;
        let terminal = resolved.address;
        // ONE `root_info_for` yields BOTH the owning connection id and the
        // owning-layer instance name (`RootInfo::owning_target`), so a live
        // route change cannot race two independent lookups into pairing one
        // backend's id with another backend's target. `owning_target` crosses
        // the plugin ABI, so a loaded composite backend resolves correctly;
        // `owning_target_for` is a fallback only for a plugin that reports a
        // connection but predates the `owning_target` field.
        //
        // Error text names only the alias's own `from`/`to` (the caller's own
        // configuration), never the chain-resolved physical terminal — the same
        // leak-proofing the success path applies to `current_addresses`.
        let info = self
            .inner_root_info(&terminal, cx, Lookup::NoWait, cancel.clone())
            .await
            .map_err(|err| {
                Error::new(
                    err.code(),
                    format!(
                        "alias `{}` (→ `{}`) cannot delegate auth: its target resolves to no \
                         serving route",
                        rule.from, rule.to
                    ),
                )
            })?;
        let Some(connection_id) = info.connection_id else {
            return Err(Error::new(
                ErrorCode::PreconditionFailed,
                format!(
                    "alias `{}` (→ `{}`) cannot delegate auth: its target is served by a route \
                     with no owning connection (a static route); authenticate the backend \
                     directly",
                    rule.from, rule.to
                ),
            ));
        };
        let target = match info.owning_target {
            Some(target) => target,
            None => self
                .inner
                .owning_target_for(&terminal, cx, cancel)
                .await
                .ok_or_else(|| {
                    Error::new(
                        ErrorCode::PreconditionFailed,
                        format!(
                            "alias `{}` (→ `{}`) cannot delegate auth: its target has no owning \
                             connection layer",
                            rule.from, rule.to
                        ),
                    )
                })?,
        };
        let backend_key = ConnectionKey {
            target,
            id: connection_id,
        };
        Ok(AuthDelegation {
            rule,
            backend_key,
            hops: resolved.hops,
        })
    }
}

/// How a route lookup made by the alias layer may answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lookup {
    /// The held [`Layer::root_info_for`]: it waits for the route state to
    /// settle, so it describes the route the operation it guards will take.
    Settled,
    /// The no-wait [`Layer::root_info_for_cached`] first, which answers from
    /// the table as published and may not be current; only when it declines,
    /// the held lookup. For connection management, whose connection may be
    /// what a held lookup waits for.
    NoWait,
}

/// The resolved target of an alias-keyed auth op: the alias
/// `rule` (for re-projecting the response to its identity), the backend
/// [`ConnectionKey`] to forward the op to, and the applied chain `hops` (for
/// re-projecting returned addresses back into alias space).
struct AuthDelegation {
    rule: AliasRule,
    backend_key: ConnectionKey,
    hops: Vec<(Url, Url)>,
}

/// Rewrite a delegated auth error so it discloses nothing of the backend's
/// physical namespace to the alias caller. The backend's free-text message,
/// `reason`, and recovery hint are dropped, not merely re-redacted: redaction
/// preserves a URL's scheme/host/path, so any of those fields could carry the
/// physical address (`s3://private-bucket/tenant/path`) the alias projection
/// exists to hide. The replacement names only the alias `from` (the caller's
/// own configuration), preserves the error code, and re-projects a
/// backend-referencing [`ErrorContext::Auth`] `connection_id` to the alias rule
/// id (so the caller can still correlate the failure with the row it
/// authenticated).
fn reproject_auth_error(rule: &AliasRule, err: Error) -> Error {
    let mut out = Error::new(
        err.code(),
        format!("delegated authentication for alias `{}` failed", rule.from),
    );
    if let Some(ErrorContext::Auth { expired_at, .. }) = err.context() {
        out = out.with_context(ErrorContext::Auth {
            connection_id: rule.id.clone(),
            reason: None,
            expired_at: *expired_at,
        });
    }
    out
}

/// Re-project a backend `Connection` returned by a delegated auth op back into
/// the alias's user-facing identity: the row keeps the ALIAS
/// identity — id, `alias` kind, display name, source, user metadata, exactly
/// the `list_connections` view ([`alias_connection`]) — while carrying the
/// backend's live auth facts (`auth_state`, `capabilities`, `last_probed`).
/// Backend addresses that fall under the applied chain re-project into the
/// caller's namespace; addresses outside the alias's window are dropped (they
/// are not reachable through this alias and would leak the physical
/// namespace). When nothing maps, the alias's own `from` (the
/// [`alias_connection`] default) stands.
fn project_delegated_connection(
    rule: &AliasRule,
    hops: &[(Url, Url)],
    backend: Connection,
    target: &str,
) -> Result<Connection> {
    // The ALIAS name, never the backend's. This row keeps the alias identity
    // throughout, so a caller building a `ConnectionKey` from it must reach the
    // rule; inheriting the backend's target here would aim a removal at the
    // physical connection the alias conceals.
    let mut projected = alias_connection(rule, target);
    // A failure-bearing auth state carries an `ErrorContext::Auth
    // { connection_id }` (and physical-URL free text) naming the physical
    // backend; re-project every such error to the alias id so the connection
    // view, like the event stream, never surfaces backend identity. `AuthFailed`
    // carries one directly; a parked `AwaitingAuth` records the last attempt's
    // error (`ConnectionSet::park` commits exactly this). `Authenticated` /
    // `Anonymous` carry none.
    projected.auth_state = match backend.auth_state {
        ConnectionAuthState::AuthFailed { error, attempts } => ConnectionAuthState::AuthFailed {
            error: reproject_auth_error(rule, error),
            attempts,
        },
        ConnectionAuthState::AwaitingAuth {
            reason,
            last_attempt,
        } => ConnectionAuthState::AwaitingAuth {
            reason,
            last_attempt: last_attempt.map(|attempt| AuthAttempt {
                at: attempt.at,
                error: attempt.error.map(|err| reproject_auth_error(rule, err)),
            }),
        },
        other => other,
    };
    projected.capabilities = backend.capabilities;
    projected.last_probed = backend.last_probed;
    let chain = Projection::of_hops(hops);
    let mut addresses = Vec::new();
    for address in &backend.current_addresses {
        let mapped = project_back(&chain, address)?;
        if &mapped != address {
            addresses.push(mapped);
        }
    }
    if !addresses.is_empty() {
        projected.current_addresses = addresses;
    }
    Ok(projected)
}

/// Re-project a delegated [`AuthEventStream`]. `Succeeded`'s `connection` is
/// re-projected to the alias identity (through [`project_delegated_connection`]),
/// and any backend-referencing `ErrorContext::Auth { connection_id }` on a
/// `Failed` event OR an `Err` stream item (through [`reproject_auth_error`]) —
/// the failure path reveals exactly the backend identity the success path hides,
/// and re-projecting the id also lets the caller correlate the failure with the
/// alias row it authenticated. The purely interactive events
/// (`OpenBrowser`/`DeviceCode`/`Progress`/`Cancelled`) carry IdP material, not
/// storage addresses, and pass through unchanged.
///
/// `Succeeded.credentials` are **scrubbed to `None`**. A delegated backend
/// commits its own credentials through its connection lifecycle (a
/// `ConnectionSet` backend does exactly this — it applies + scrubs the bundle
/// against the entry the flow ran against, so a delegated `Succeeded` normally
/// arrives here already `None`). The alias must never forward a raw bundle for
/// the host to re-apply by the *alias* key: that key is re-resolved on the
/// separate credential-update call and could drift if the alias row is removed
/// and recreated with the same id mid-flow, sending one backend's tokens to
/// another. Scrubbing binds credential application to the backend the flow
/// resolved, not to a re-resolvable alias key.
fn project_auth_events(
    rule: AliasRule,
    hops: Vec<(Url, Url)>,
    stream: AuthEventStream,
    target: String,
) -> AuthEventStream {
    Box::new(stream.map(move |event| match event {
        Ok(AuthEvent::Succeeded {
            connection,
            credentials: _,
        }) => Ok(AuthEvent::Succeeded {
            connection: Box::new(project_delegated_connection(
                &rule,
                &hops,
                *connection,
                &target,
            )?),
            credentials: None,
        }),
        Ok(AuthEvent::Failed { error }) => Ok(AuthEvent::Failed {
            error: reproject_auth_error(&rule, error),
        }),
        Ok(other) => Ok(other),
        Err(error) => Err(reproject_auth_error(&rule, error)),
    }))
}

// `owned_targets`/`list_kinds` delegate through the trait defaults (which
// already compose this connection-owning wrapper's own name with `inner`);
// every other slot below is bespoke: address-bearing ops rewrite + project,
// `list_connections` unions this wrapper's rules with `inner`'s, and the
// connection-lifecycle ops gate on the wrapper as target.
#[async_trait]
impl Layer for AliasWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn supports_buffered_write_capture(&self) -> bool {
        self.inner.supports_buffered_write_capture()
    }

    fn invalidate_cached_metadata_subtree(&self, prefix: &Url) {
        let rules = self.current_rules();
        for candidate in invalidation_candidates(&rules.alias_pairs_for(prefix), prefix) {
            self.inner.invalidate_cached_metadata_subtree(&candidate);
        }
    }

    /// Resolve this alias's own rules before asking the child, so connection
    /// ownership composes across STACKED alias wrappers exactly as data
    /// dispatch does: a caller (e.g. an outer alias delegating through this one)
    /// probing an alias-space address gets the physical owner's instance name,
    /// not a dead-end on the raw alias URL. On an unrewritten address this is
    /// the trait default (delegate to the child unchanged). Suppression is NOT
    /// re-checked here — connection ownership is not an address-read.
    async fn owning_target_for(
        &self,
        url: &Url,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Option<String> {
        let rules = self.current_rules();
        let resolved = self
            .walk_chain_async(&rules, url, Lookup::NoWait, cancel.clone())
            .await
            .ok()?;
        self.inner
            .owning_target_for(&resolved.address, cx, cancel)
            .await
    }

    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        let rules = self.rules.try_read()?.clone();
        let resolved = match walk_chain_if_ready(&rules.alias_pairs_for(url), url, |addr| {
            let info = self.inner.root_info_for_cached(addr, &Extensions::new())?;
            Some(
                info.ok()
                    .filter(|info| address::root_covers(info, addr))
                    .map(|info| Specificity::of(&info.root)),
            )
        })? {
            Ok(resolved) => Self::stamp_first_hop(&rules, resolved),
            Err(error) => return Some(Err(error)),
        };
        let inner_info = self.inner.root_info_for_cached(&resolved.address, cx)?;
        Some(Self::project_root_info(&resolved, inner_info))
    }

    async fn root_info_for(
        &self,
        url: &Url,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<RootInfo> {
        let resolved = self.resolve(url, cancel.clone()).await?;
        let inner_info = self
            .inner
            .root_info_for(&resolved.address, cx, cancel)
            .await;
        Self::project_root_info(&resolved, inner_info)
    }

    async fn list_address_roots(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
        // Subscribe to the local rule-change broadcast BEFORE snapshotting, so a
        // rule mutation racing between the two is delivered on the stream rather
        // than lost.
        let local = BroadcastStream::new(self.rules.subscribe_deferred())
            .map(|item| item.map_err(|error| Error::new(ErrorCode::Internal, error.to_string())));
        let rules = self.current_rules();
        let (mut snapshot, inner_stream) = self.inner.list_address_roots(cx, cancel).await?;
        // Pass inner roots through and synthesize a root for every alias with
        // a live terminal state. Derived aliases carry hidden presentation.
        let mut inner_roots = snapshot.roots.clone();
        snapshot.roots = project_advertised_roots(&rules.alias_projection(), snapshot.roots);
        // The wrapper always exposes an update stream now, because runtime rule
        // mutations synthesize root changes even when `inner` is static.
        snapshot.updates = true;
        // Merge `inner`'s projected updates with the local rule-change
        // broadcast. The projection closure re-reads the CURRENT rules per
        // change (a rule added after this subscribe still filters correctly);
        // the `.map` is synchronous, so the read guard never spans an await.
        let merged: RootInfoUpdateStream = match inner_stream {
            Some(inner_stream) => {
                // A `ReadHandle`, not a clone of the whole `Sequenced`: this
                // closure is RETURNED to the caller and outlives this call, and
                // anything that owns a sender would keep the local half of the
                // merged stream open forever, so a consumer draining to EOF
                // would hang.
                let rules_handle = self.rules.read_handle();
                let projected = inner_stream.map(move |change| {
                    let rules = rules_handle.read().clone();
                    change.map(|change| {
                        project_root_change(&rules.alias_projection(), change, &mut inner_roots)
                    })
                });
                Box::pin(futures::stream::select(local, projected))
            }
            None => Box::pin(local),
        };
        Ok((snapshot, Some(merged)))
    }

    async fn stat(
        &self,
        mut request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let info = self.inner.stat(request, cancel).await?;
        project_info(&chain, info)
    }

    async fn read(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let result = self.inner.read(request, cancel).await?;
        project_read_result(&chain, result)
    }

    async fn write(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let result = self.inner.write(request, cancel).await?;
        project_write_result(&chain, result)
    }

    async fn write_stream(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let result = self.inner.write_stream(request, cancel).await?;
        project_write_result(&chain, result)
    }

    async fn write_redirect(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteRedirectBatch> {
        // The redirect batch carries external (presigned) URLs, not backend
        // addresses, so it is forwarded unprojected.
        request.input.address = self
            .resolve(&request.input.address, cancel.clone())
            .await?
            .address;
        self.inner.write_redirect(request, cancel).await
    }

    async fn continue_write(
        &self,
        mut request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let step = self.inner.continue_write(request, cancel).await?;
        project_write_step(&chain, step)
    }

    async fn delete(
        &self,
        mut request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        request.input.address = self
            .resolve(&request.input.address, cancel.clone())
            .await?
            .address;
        self.inner.delete(request, cancel).await
    }

    async fn copy(
        &self,
        mut request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let source = self.resolve(&request.input.source, cancel.clone()).await?;
        let destination = self
            .resolve(&request.input.destination, cancel.clone())
            .await?;
        // The returned step carries the destination address, so it projects
        // back through the destination's applied chain.
        let chain = Projection::back(&destination, &request.input.destination);
        request.input.source = source.address;
        request.input.destination = destination.address;
        let step = self.inner.copy(request, cancel).await?;
        project_write_step(&chain, step)
    }

    async fn rename(
        &self,
        mut request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        request.input.source = self
            .resolve(&request.input.source, cancel.clone())
            .await?
            .address;
        request.input.destination = self
            .resolve(&request.input.destination, cancel.clone())
            .await?
            .address;
        self.inner.rename(request, cancel).await
    }

    async fn update_metadata(
        &self,
        mut request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let info = self.inner.update_metadata(request, cancel).await?;
        project_item_info(&chain, info)
    }

    async fn check_access(
        &self,
        mut request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        request.input.address = self
            .resolve(&request.input.address, cancel.clone())
            .await?
            .address;
        self.inner.check_access(request, cancel).await
    }

    async fn materialize(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let delegate = self.inner.materialize(request, cancel).await?;
        project_delegate(&chain, delegate)
    }

    async fn list_stream(
        &self,
        mut request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let resolved = self.resolve(&request.input.prefix, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.prefix);
        request.input.prefix = resolved.address;
        let stream = self.inner.list_stream(request, cancel).await?;
        Ok(Box::pin(stream.map(move |item| {
            item.and_then(|info| project_info(&chain, info))
        })))
    }

    async fn list_versions(
        &self,
        mut request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let stream = self.inner.list_versions(request, cancel).await?;
        Ok(Box::pin(stream.map(move |item| {
            item.and_then(|info| project_info(&chain, info))
        })))
    }

    async fn get_latest_version(
        &self,
        mut request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let info = self.inner.get_latest_version(request, cancel).await?;
        project_info(&chain, info)
    }

    async fn watch_directory(
        &self,
        mut request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        let resolved = self.resolve(&request.input.prefix, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.prefix);
        request.input.prefix = resolved.address;
        let stream = self.inner.watch_directory(request, cancel).await?;
        Ok(project_change_stream(chain, stream))
    }

    async fn create_directory(
        &self,
        mut request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let resolved = self.resolve(&request.input.address, cancel.clone()).await?;
        let chain = Projection::back(&resolved, &request.input.address);
        request.input.address = resolved.address;
        let info = self.inner.create_directory(request, cancel).await?;
        project_item_info(&chain, info)
    }

    async fn delete_directory(
        &self,
        mut request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        request.input.address = self
            .resolve(&request.input.address, cancel.clone())
            .await?
            .address;
        self.inner.delete_directory(request, cancel).await
    }

    /// This connection-owning wrapper's rules unioned with `inner`'s
    /// connections (`self ∪ inner`, per the RFC identity table). Subscribes to
    /// the local connection-change broadcast under the snapshot's read guard
    /// so each mutation is either in the snapshot or delivered on the stream.
    async fn list_connections(
        &self,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<(ConnectionSnapshot, Option<ConnectionUpdateStream>)> {
        let (rules, receiver) = {
            let rules = self.rules.read();
            (rules.clone(), self.rules.subscribe_primary())
        };
        let local = BroadcastStream::new(receiver)
            .map(|item| item.map_err(|error| Error::new(ErrorCode::Internal, error.to_string())));
        let (inner_snapshot, inner_stream) = self.inner.list_connections(cx, cancel).await?;
        let mut connections: Vec<Connection> = rules
            .aliases
            .iter()
            .map(|rule| alias_connection(rule, &self.name))
            .collect();
        // Connection ids are unique only WITHIN an owner. This union places
        // alias-wrapper-owned ids and inner ids into one flat id-space, so a
        // collision between the two id-spaces is possible; a caller that needs
        // to disambiguate reads each row's `owning_target` — this wrapper's name
        // on the rows above, the backend's on inner's. Enforcing global
        // uniqueness would require querying `inner` on every add (racy against
        // inner's own mutations), so this is a documented constraint, not an
        // enforced one.
        //
        // **The alias projects addresses, not ownership.** Inner rows keep their
        // own target rather than having it cleared the way a synthesized ROOT
        // does (`synthesize_alias_root`): they pass through unprojected, so the
        // target is a true fact about the row a caller is holding, and it is the
        // very thing the paragraph above tells that caller to disambiguate by.
        // There is nothing concealed by withholding it either — `owning_target_for`
        // and `resolve_auth_delegation` both already resolve through to the
        // physical terminal.
        let has_local_rows = !connections.is_empty();
        let inner_has_updates = inner_stream.is_some();
        // Merge `inner`'s connection updates (a backend below can add/remove
        // connections at runtime) with the local broadcast. `inner`'s
        // connections pass through unprojected — they are the backend's own,
        // not results of forward-rewritten requests.
        let merged: ConnectionUpdateStream = match inner_stream {
            Some(inner_stream) => {
                let mut local_rows = connections.clone();
                Box::pin(
                    futures::stream::select(
                        local.map(|change| (true, change)),
                        inner_stream.map(|change| (false, change)),
                    )
                    .map(move |(is_local, change)| {
                        let mut change = change?;
                        match (&mut change, is_local) {
                            (
                                ConnectionChange::Added(row) | ConnectionChange::Updated(row),
                                true,
                            ) => {
                                if let Some(retained) =
                                    local_rows.iter_mut().find(|retained| retained.id == row.id)
                                {
                                    *retained = row.clone();
                                } else {
                                    local_rows.push(row.clone());
                                }
                            }
                            (ConnectionChange::Removed { id }, true) => {
                                local_rows.retain(|row| row.id != *id);
                            }
                            (ConnectionChange::Snapshot(rows), false) => {
                                // A replacement describes the whole wrapper. Use only
                                // delivered local changes: current rules can include
                                // mutations still queued on the local stream.
                                let mut combined = local_rows.clone();
                                combined.append(rows);
                                *rows = combined;
                            }
                            _ => {}
                        }
                        Ok(change)
                    }),
                )
            }
            None => Box::pin(local),
        };
        connections.extend(inner_snapshot.connections);
        // `updates` must reflect a real live stream for the listed rows. The
        // local rule-mutation broadcast covers alias rows; inner rows
        // are live only when `inner` itself supplies an update stream. Report
        // `true` only when a live source actually exists — not unconditionally,
        // which would promise live updates for inner rows that a static inner
        // will never send.
        let updates = has_local_rows || inner_has_updates;
        Ok((
            ConnectionSnapshot {
                connections,
                updates,
            },
            Some(merged),
        ))
    }

    // --- connection lifecycle ---------------------------------------
    //
    // When the request targets this wrapper, the alias rule set is
    // mutated directly; otherwise it delegates to the inner connection owner.

    async fn probe(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            return self.inner.probe(request, cancel).await;
        }
        // Validate the rule fragment without registering it — side-effect-free.
        // A green probe must imply a viable add, so it enforces the SAME
        // preconditions `add_connection` does: kind/persist, a valid id,
        // and the duplicate-id check `add_connection` runs.
        let connection = &request.input.connection;
        self.validate_connection_request(connection)?;
        let id = connection_id(connection)?;
        if self.current_rules().contains_id(&id) {
            return Err(Error::new(
                ErrorCode::AlreadyExists,
                format!("connection id `{}` already exists", id.0),
            ));
        }
        let source = AliasSource::Runtime {
            persisted: connection.persist,
        };
        match parse_rule_fragment(connection)? {
            RuleFragment::Alias { from, to } => {
                // Chain-validate the prospective rule set (current + candidate)
                // exactly as `add_connection` would, but discard it — including
                // the derived-rule eviction, or a probe would report
                // `AlreadyExists` for an add that succeeds.
                let mut candidate = (*self.current_rules()).clone();
                evict_derived_duplicates(&mut candidate, &from);
                candidate.aliases.push(AliasRule {
                    id,
                    from,
                    to,
                    source,
                    display_name: connection.display_name.clone(),
                    user_metadata: UserMetadata::new(),
                    derived_from: None,
                });
                validate_alias_rules(&candidate.alias_pairs())?;
                Ok(alias_connection(
                    candidate.aliases.last().expect("just pushed"),
                    &self.name,
                ))
            }
        }
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.target != self.name {
            let requested_target = request.input.target.clone();
            let connection = self.inner.add_connection(request, cancel.clone()).await?;
            self.derive_for_registered(&connection, &requested_target, cancel, None, None)
                .await?;
            return Ok(connection);
        }
        // Held from here through the commit below: the precheck, the
        // downstream eviction and the authoritative commit are one sequence,
        // and a mutation landing between them could make the commit reject
        // rows the eviction had already deleted. See the `mutations` field.
        let mutation = self.mutations.lock().await;
        let connection = &request.input.connection;
        // Reject mis-kinded and persist-requesting requests up front.
        self.validate_connection_request(connection)?;
        let id = connection_id(connection)?;
        let fragment = parse_rule_fragment(connection)?;
        let source = AliasSource::Runtime {
            persisted: connection.persist,
        };
        let display_name = connection.display_name.clone();
        // Captured before the fragment moves into the commit closure: an
        // explicit alias rule must also evict derived copies an INNER alias
        // wrapper holds on the same scope (see the pre-commit call below).
        let RuleFragment::Alias { from, to } = &fragment;
        let explicit_rule = Some((from.clone(), to.clone()));
        // Explicit beats derived ACROSS stacked alias wrappers too: the local
        // eviction inside the commit reaches only this wrapper's own rows, but
        // a derived copy held by an inner alias layer covers the same scope at
        // equal specificity — which interrupts this rule's chain at dispatch
        // and keeps routing past the operator's rewrite.
        //
        // BEFORE the commit, because the commit is what makes the rule
        // visible: it sends `Added` and tickets the root change under the
        // guard. A subscriber acting on that announcement while an inner
        // derived copy still covered the scope would dispatch through the
        // copy — landing a request, possibly a write, on the very backend the
        // operator's rule exists to replace. Taking the scope over first means
        // the rule is never announced in a state where it does not yet apply,
        // and an eviction that fails returns before anything is published, so
        // there is no transient `Added` and nothing to roll back.
        //
        // A refused rule must still evict nothing, so the prospective set is
        // pre-checked first; the commit re-runs those same rejections under
        // the guard, where they are authoritative.
        //
        // A copy this FOUND and could not remove is fatal. A scan that could
        // not run at all is warned about instead; see
        // `evict_downstream_derived` for why the two differ.
        if let Some((from, to)) = &explicit_rule {
            self.precheck_alias_candidate(&id, from, to)?;
            self.evict_downstream_derived(std::slice::from_ref(from), cancel.clone())
                .await?;
        }
        // Read-modify-write under the write guard so a duplicate-id check and
        // the swap are atomic against concurrent adds. `validate_alias_rules`
        // (the eager check) runs on the candidate before it is committed, so
        // an over-cap/cycling add is rejected without ever being installed. The
        // rejections return `Err` from INSIDE the commit closure, so a rejected
        // add stamps no ticket at all; the guard drops on the way out, and
        // parking_lot never poisons.
        let (old, new, new_connection, deferred) = self.rules.commit(|rules, commit| {
            let old: Arc<RuleSet> = rules.clone();
            if old.contains_id(&id) {
                return Err(Error::new(
                    ErrorCode::AlreadyExists,
                    format!("connection id `{}` already exists", id.0),
                ));
            }
            let mut candidate = (*old).clone();
            let new_connection = match fragment {
                RuleFragment::Alias { from, to } => {
                    // An explicit rule evicts derived rules on the same scope
                    // (see [`evict_derived_duplicates`]): the operator's
                    // authored `from`→`to` wins over the auto-generated one,
                    // rather than being refused as a duplicate of a rule
                    // nobody wrote.
                    let evicted = evict_derived_duplicates(&mut candidate, &from);
                    let rule = AliasRule {
                        id,
                        from,
                        to,
                        source,
                        display_name,
                        user_metadata: UserMetadata::new(),
                        derived_from: None,
                    };
                    candidate.aliases.push(rule.clone());
                    // Validate BEFORE announcing the evictions: an `Err` here
                    // means no swap, so an already-broadcast `Removed` would
                    // strand delta consumers on a rule the set still has.
                    validate_alias_rules(&candidate.alias_pairs())?;
                    // Evictions land before the add so a delta consumer never
                    // holds two rules on one scope.
                    for evicted in evicted {
                        commit.send(ConnectionChange::Removed { id: evicted });
                    }
                    alias_connection(&rule, &self.name)
                }
            };
            let new = Arc::new(candidate);
            *rules = Arc::clone(&new);
            // Both notifications are sequenced by the guard that serializes the
            // swaps: the connection change is SENT here, and the root change is
            // TICKETED here (its delta needs an inner re-query, so it cannot be
            // computed under a lock). Sending from after the guard dropped would
            // let a concurrent remove commit and emit its `Removed` in between,
            // so a delta consumer ends up with a connection the rule set no
            // longer has. `broadcast::send` neither blocks nor awaits — it wakes
            // receivers, it does not run them — so it is safe under the guard.
            commit.send(ConnectionChange::Added(new_connection.clone()));
            Ok((old, new, new_connection, commit.defer()))
        })?;
        // Released before the notification. The lock exists to keep the
        // precheck true at the commit, and the commit is done; the root-change
        // delta is sequenced by its own ticket, and holding this across it
        // would forbid the very add/remove interleaving that ordering exists
        // to handle (with no runtime the notification runs INLINE, so a parked
        // adder would block every other mutation for the length of an inner
        // re-query).
        drop(mutation);
        self.notify_root_change(deferred, old, new).await;
        Ok(new_connection)
    }

    async fn replace_connection(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target == self.name {
            return Err(Error::new(
                ErrorCode::Unsupported,
                "alias rules are not route-serving connections; change them by remove-then-add",
            ));
        }
        bail_if_cancelled(&cancel)?;
        let wrapper = self.weak_self.upgrade().expect("a live alias wrapper");
        let (send, receive) = tokio::sync::oneshot::channel();
        // Own the inner call as well as the handoff: a child can commit and
        // then suspend before returning its successor. Dropping the caller
        // must not drop the only future that can reconcile that commit.
        let replacement = async move {
            let result = wrapper.replace_and_reconcile(request, cancel).await;
            let _ = send.send(result);
        };
        // A process-owned executor keeps the handoff alive across caller-runtime
        // shutdown and supplies Tokio I/O and timers to the inner layer.
        static RUNTIME: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
        RUNTIME
            .get_or_init(|| {
                tokio::runtime::Builder::new_multi_thread()
                    .enable_all()
                    .thread_name("ovs-alias-replace")
                    .on_thread_start(ovstorage_plugin::runtime_thread::mark_runtime_thread)
                    .build()
                    .expect("build the alias replacement runtime")
            })
            .spawn(replacement);
        receive.await.map_err(|_| {
            Error::new(
                ErrorCode::CommitAmbiguous,
                "alias replacement worker stopped; re-read the connection snapshot",
            )
        })?
    }

    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if key.input.target != self.name {
            let owner = key.input.clone();
            self.inner.remove_connection(key, cancel).await?;
            // The backend connection is gone; its derived alias rules go with
            // it. After the delegate returned, so a refused removal
            // withdraws nothing.
            self.withdraw_derived_rules(&owner, None).await;
            return Ok(());
        }
        // Serialized against the explicit-add sequence, whose precheck must
        // still be true when it commits. See the `mutations` field.
        let mutation = self.mutations.lock().await;
        let id = &key.input.id;
        // Every rejection returns `Err` from inside the commit closure, so a
        // rejected removal stamps no ticket.
        let (old, new, deferred) = self.rules.commit(|rules, commit| {
            let old: Arc<RuleSet> = rules.clone();
            let mut candidate = (*old).clone();
            let removed =
                if let Some(pos) = candidate.aliases.iter().position(|rule| &rule.id == id) {
                    let removed = candidate.aliases.remove(pos).id;
                    // Removing a more-specific alias can expose a cycle it shielded:
                    // e.g. removing `a:/// -> b:///guard/` unmasks a latent
                    // `a:/// <-> b:///` loop. Re-validate the post-remove set before
                    // committing the swap, rejecting a removal that would leave the
                    // rule set invalid.
                    validate_alias_rules(&candidate.alias_pairs())?;
                    removed
                } else {
                    return Err(Error::new(ErrorCode::NotFound, "connection does not exist"));
                };
            let new = Arc::new(candidate);
            *rules = Arc::clone(&new);
            // Sent and ticketed under the guard, as in `add_connection`: an
            // `add` racing this must not deliver its `Added` after this
            // `Removed` on either channel.
            commit.send(ConnectionChange::Removed { id: removed });
            Ok((old, new, commit.defer()))
        })?;
        drop(mutation);
        // The synthesized root-change emission is projected through the same
        // helper as the snapshot, so the stream remains consistent with a
        // fresh listing after removal.
        self.notify_root_change(deferred, old, new).await;
        Ok(())
    }

    /// Alias-keyed credential updates delegate to the downstream backend
    /// connection: the alias resolves its chain terminal, the
    /// credentials are applied to the OWNING connection, and the returned row
    /// re-projects to the alias's user-facing identity.
    async fn update_connection_credentials(
        &self,
        request: Request<UpdateConnectionCredentialsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target != self.name {
            return self
                .inner
                .update_connection_credentials(request, cancel)
                .await;
        }
        let AuthDelegation {
            rule,
            backend_key,
            hops,
        } = self
            .resolve_auth_delegation(&request.input.key, &request.extensions, cancel.clone())
            .await?;
        let forwarded = Request {
            extensions: request.extensions,
            input: UpdateConnectionCredentialsRequest {
                key: backend_key,
                credentials: request.input.credentials,
            },
        };
        // A backend `Err` carries an `ErrorContext::Auth { connection_id }`
        // naming the physical backend; re-project it to the alias identity so
        // the failure path, like the success path, never surfaces backend
        // identity or its physical namespace.
        let backend = self
            .inner
            .update_connection_credentials(forwarded, cancel)
            .await
            .map_err(|err| reproject_auth_error(&rule, err))?;
        project_delegated_connection(&rule, &hops, backend, &self.name)
    }

    async fn update_connection_attributes(
        &self,
        request: Request<UpdateConnectionAttributesRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        if request.input.key.target != self.name {
            return self
                .inner
                .update_connection_attributes(request, cancel)
                .await;
        }
        // Serialized against the explicit-add sequence; see the `mutations`
        // field.
        let mutation = self.mutations.lock().await;
        let id = &request.input.key.id;
        let patch = &request.input.patch;
        // Every rejection returns `Err` from inside the commit closure, so a
        // rejected patch stamps no ticket.
        let (old, new, updated, deferred) = self.rules.commit(|rules, commit| {
            let old: Arc<RuleSet> = rules.clone();
            let mut candidate = (*old).clone();
            let updated = if let Some(rule) =
                candidate.aliases.iter_mut().find(|rule| &rule.id == id)
            {
                apply_presentation_patch(&mut rule.display_name, &mut rule.user_metadata, patch)?;
                if patch.visible.is_some() {
                    return Err(Error::new(
                        ErrorCode::InvalidArgument,
                        "alias visibility is not configurable; use the hide layer",
                    ));
                }
                alias_connection(rule, &self.name)
            } else {
                return Err(Error::new(ErrorCode::NotFound, "connection does not exist"));
            };
            let new = Arc::new(candidate);
            *rules = Arc::clone(&new);
            // Sent and ticketed under the guard, as in `add_connection`.
            commit.send(ConnectionChange::Updated(updated.clone()));
            Ok((old, new, updated, commit.defer()))
        })?;
        drop(mutation);
        self.notify_root_change(deferred, old, new).await;
        Ok(updated)
    }

    /// Alias-keyed token reads delegate to the downstream backend connection
    /// the alias resolves to, like credential updates; other targets pass
    /// through to the inner layer.
    async fn current_access_token(
        &self,
        key: Request<ConnectionKey>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessToken> {
        if key.input.target != self.name {
            return self.inner.current_access_token(key, cancel).await;
        }
        let AuthDelegation {
            rule, backend_key, ..
        } = self
            .resolve_auth_delegation(&key.input, &key.extensions, cancel.clone())
            .await?;
        let forwarded = Request {
            extensions: key.extensions,
            input: backend_key,
        };
        self.inner
            .current_access_token(forwarded, cancel)
            .await
            .map_err(|err| reproject_auth_error(&rule, err))
    }

    /// Alias-keyed interactive auth delegates to the downstream backend
    /// connection: the flow runs against the OWNING
    /// connection, and the event stream re-projects `Succeeded` back to the
    /// alias's user-facing identity (interactive events pass through — they
    /// carry IdP material, not storage addresses).
    async fn authenticate_connection(
        &self,
        request: Request<AuthenticateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AuthEventStream> {
        if request.input.key.target != self.name {
            return self.inner.authenticate_connection(request, cancel).await;
        }
        let AuthDelegation {
            rule,
            backend_key,
            hops,
        } = self
            .resolve_auth_delegation(&request.input.key, &request.extensions, cancel.clone())
            .await?;
        let forwarded = Request {
            extensions: request.extensions,
            input: AuthenticateRequest {
                key: backend_key,
                capability: request.input.capability,
                auto_open_browser: request.input.auto_open_browser,
            },
        };
        // An immediate (pre-stream) backend error carries backend-scoped text +
        // an `ErrorContext::Auth { connection_id }`; re-project it like the
        // stream errors and the update-credentials seam.
        let stream = self
            .inner
            .authenticate_connection(forwarded, cancel)
            .await
            .map_err(|err| reproject_auth_error(&rule, err))?;
        Ok(project_auth_events(rule, hops, stream, self.name.clone()))
    }
}

/// Apply an [`AttributePatch`]'s presentation fields (`display_name`,
/// `user_metadata`) to a rule. `access_mode` is ignored — alias connections are
/// credentialless and carry no access mode. Rejects a patch that writes either
/// of the wrapper-managed discriminator keys
/// (`ALIAS_TO_KEY`/`ALIAS_DERIVED_FROM_KEY`)
/// into stored `user_metadata`: those are stamped on read from the rule's own
/// fields, so accepting them verbatim would either corrupt the round-trip (an
/// authored rule forged as generated) or be silently overwritten at projection
/// time (an `Ok` for a write with no effect). The scheme-fallback marker
/// (`SCHEME_FALLBACK_KEY`) is refused on a different ground: the shared route
/// table treats a marked hostless root as the catch-all for its scheme, so an
/// attribute patch able to write the marker onto a projected root would turn
/// an ordinary alias into a scheme-wide fallback the operator never granted.
fn apply_presentation_patch(
    display_name: &mut Option<String>,
    user_metadata: &mut UserMetadata,
    patch: &AttributePatch,
) -> Result<()> {
    for key in patch.user_metadata.keys() {
        if key == ALIAS_TO_KEY
            || key == ALIAS_DERIVED_FROM_KEY
            || key == SCHEME_FALLBACK_KEY
            || key == UNSCOPED_FILE_ROOT_KEY
        {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("`{key}` is a reserved alias metadata key and cannot be patched"),
            ));
        }
    }
    if let Some(name) = &patch.display_name {
        *display_name = Some(name.clone());
    }
    for (key, value) in &patch.user_metadata {
        match value {
            Some(value) => {
                user_metadata.insert(key.clone(), value.clone());
            }
            None => {
                user_metadata.remove(key);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod same_node_scope_tests {
    //! Two spellings of one scope must not both load.
    //!
    //! They tie on rank, so declaration order decides which rewrite wins.
    use super::*;

    fn url(value: &str) -> Url {
        address::parse(value).unwrap()
    }

    #[test]
    fn two_spellings_of_one_alias_from_fail_to_load() {
        for (first, second) in [
            ("alias:///team", "alias:///team/"),
            ("alias:///team/", "alias:///team"),
        ] {
            let rules = vec![
                (url(first), url("s3://b/one/")),
                (url(second), url("s3://b/two/")),
            ];
            let error = validate_alias_rules(&rules)
                .expect_err("two spellings of one `from` scope must be refused");
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
        }

        // The control: two genuinely different scopes still load.
        validate_alias_rules(&[
            (url("alias:///team/"), url("s3://b/one/")),
            (url("alias:///other/"), url("s3://b/two/")),
        ])
        .unwrap();
    }

    /// An alias `from` carrying credentials does not load, and `to` still may.
    ///
    /// Matching compares scheme, host, port and path, so a credential-bearing
    /// `from` covers its path for every credential rather than the one
    /// written — the widening the authz policy loader refuses for an allow.
    /// The two honest cases are asserted beside it, because a refusal that
    /// also refuses the ordinary configuration is worse than the widening.
    ///
    /// **The password carries a comma deliberately.** `Error`'s redactor
    /// strips userinfo on its own for an ordinary URL, so a `reader:token`
    /// fixture would stay clean with the `RedactedUrl` rendering deleted and
    /// would prove nothing about it. `scan_url_at` ends a token at `,`, the
    /// truncated token then fails to parse, and the whole thing is emitted
    /// verbatim — so only the rendering under test can catch this one.
    #[test]
    fn an_alias_from_carrying_credentials_is_refused() {
        let error = validate_alias_rules(&[(
            url("https://reader:tok,en@origin.invalid/reports/"),
            url("s3://b/reports/"),
        )])
        .expect_err("a credential-bearing `from` must be refused");
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error.message().contains("credentials"),
            "the refusal must name what is wrong with the rule: {}",
            error.message()
        );
        assert!(
            !error.message().contains("tok,en"),
            "the refusal leaked the credential: {}",
            error.message()
        );

        // A username with no password is the same widening.
        validate_alias_rules(&[(
            url("https://reader@origin.invalid/reports/"),
            url("s3://b/reports/"),
        )])
        .expect_err("a username-only `from` must be refused");

        // The duplicate `from` refusal below renders the same way, but nothing
        // can reach it carrying a secret: a `from` with a query or with
        // credentials is refused before the dedup runs. Its rendering is
        // defensive.

        // The honest cases. A `to` names the backend the rewrite reaches, so
        // its credentials are the ones the operator meant to send.
        validate_alias_rules(&[(
            url("alias:///reports/"),
            url("https://writer:token@origin.invalid/reports/"),
        )])
        .expect("credentials on `to` are the backend's own and must still load");
        validate_alias_rules(&[(url("alias:///reports/"), url("s3://b/reports/"))])
            .expect("an alias with no credentials anywhere must still load");
    }

    /// A chain diagnostic names the address without its query.
    ///
    /// Unlike the load-time refusals, `walk_chain`'s two errors render a
    /// **caller's** dispatch address, so the query is caller-controlled and
    /// reaches whatever sink receives the error. `Error`'s redactor scrubs only
    /// the provider parameter names it knows, and `api_key` is not one.
    #[test]
    fn a_chain_diagnostic_does_not_echo_the_callers_query() {
        let rules = vec![
            (url("alias:///a/"), url("alias:///b/")),
            (url("alias:///b/"), url("alias:///a/")),
        ];
        let error = match walk_chain(&rules, &url("alias:///a/x?api_key=supersecret"), |_| None) {
            Ok(resolved) => panic!(
                "a two-rule cycle must not resolve, got {}",
                resolved.address
            ),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::AliasChainTooLong);
        assert!(
            !error.message().contains("supersecret"),
            "the chain diagnostic leaked the caller's query: {}",
            error.message()
        );
        assert!(
            error.message().contains("alias:///a/x"),
            "and it must still name the address that could not resolve: {}",
            error.message()
        );
    }

    /// An authority-less alias rule does not load, and is refused before
    /// anything renders it.
    ///
    /// The TOML loader cannot produce one — it parses through `address::parse`,
    /// which refuses the class — but `AliasWrapperFactory::with_rules` reaches
    /// validation through bare `canonicalize`, which does not. For such a URL
    /// the whole post-scheme payload is the `path()`, so rendering it through
    /// `RedactedUrl` would print the credential it exists to hide.
    #[test]
    fn an_authority_less_alias_rule_is_refused_without_rendering_it() {
        for (from, to) in [
            ("urn:reader:tok,en@x/p", "s3://b/p/"),
            ("alias:///p/", "urn:reader:tok,en@x/p"),
        ] {
            let error =
                validate_alias_rules(&[(Url::parse(from).unwrap(), Url::parse(to).unwrap())])
                    .expect_err("an authority-less rule must be refused");
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert!(
                !error.message().contains("tok,en"),
                "the refusal leaked the payload: {}",
                error.message()
            );
            assert!(
                error.message().contains("authority"),
                "and it must say what is wrong: {}",
                error.message()
            );
        }
    }

    /// No alias load diagnostic echoes the configured string.
    ///
    /// `address::parse` refuses an authority-less URL and deliberately
    /// withholds the opaque payload, because for a cannot-be-a-base URL
    /// everything after the scheme is one opaque string with the userinfo
    /// inside it, which `Error`'s redactor cannot normalize. `parse_url`
    /// wrapped that safe message in one that interpolated the raw text, which
    /// put the payload back.
    ///
    /// The rows are chosen to reach BOTH arms of `parse_url`'s error path —
    /// the authority-less refusal and a plain parse failure — because both
    /// wrapped the same way. A credential-bearing prefix with an authority
    /// never gets here: it parses, and `validate_alias_rules` refuses it by
    /// the credential rule with its own redacted rendering.
    ///
    /// The identical test on the authorization policy loader
    /// (`no_load_diagnostic_echoes_a_credential`) already carries the
    /// `s3:reader:hunter2@h/x` row. This loader is the adopter that did not
    /// get it.
    #[test]
    fn no_config_diagnostic_echoes_a_credential() {
        for text in [
            // Authority-less: the payload is opaque, userinfo included.
            "s3:reader:hunter2@h/x",
            "mailto:reader:hunter2@h/x",
            // Unparseable for a reason that has nothing to do with the
            // credential, so the raw string reaches the other arm.
            "s3://reader:hunter2@h:notaport/x",
        ] {
            for key in ["from", "to", "address"] {
                let error =
                    super::parse_url(text, key).expect_err("these prefixes must all be refused");
                assert_eq!(error.code(), ErrorCode::InvalidArgument);
                assert!(
                    !error.message().contains("hunter2"),
                    "`{key}` diagnostic leaked the credential in {text}: {}",
                    error.message()
                );
                assert!(
                    error.message().contains(key),
                    "the diagnostic must still name the config key: {}",
                    error.message()
                );
            }
        }
    }

    /// The query refusal names the rule without echoing the query.
    ///
    /// The rule fires exactly when a query is present, and a query is where a
    /// SAS signature or an API key lives. `Error`'s redactor scrubs only the
    /// provider parameter names it knows, so an unrecognized one would be
    /// returned verbatim to whatever sink receives a startup failure.
    ///
    /// Asserted on both sides, because the two messages are produced by one
    /// `format!` and a `side`-dependent rendering would be the way one of them
    /// started leaking.
    #[test]
    fn the_query_refusal_does_not_echo_the_query() {
        for (from, to) in [
            ("alias:///team/?api_key=supersecret", "s3://b/team/"),
            ("alias:///team/", "s3://b/team/?api_key=supersecret"),
        ] {
            let error = validate_alias_rules(&[(url(from), url(to))])
                .expect_err("a query on either side must be refused");
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert!(
                !error.message().contains("supersecret"),
                "the refusal leaked the query value: {}",
                error.message()
            );
            // Still locatable: the message names the scope the rule is on.
            assert!(
                error.message().contains("/team/"),
                "the refusal must still name the rule: {}",
                error.message()
            );
        }
    }

    /// Rank on depth, not on how the scope was spelled — asserted as an
    /// **outcome**.
    ///
    /// The previous version called `node_segment_count` on two URLs and
    /// asserted `2 > 1`. That could not fail: canonicalization erases the
    /// premise (`alias:///%74eam/` becomes `alias:///team/`, 14 bytes against
    /// the 22 the test was reasoning about), and neither
    /// `longest_matching_rule` was never called, so
    /// reverting the ranking to `as_str().len()` left it green.
    ///
    /// Finding a real disagreement needs care, because nesting normally makes
    /// the two metrics agree — a covering ancestor is usually the shorter
    /// string. Two rules that both cover one address share a scheme and an
    /// authority and nest by path, so without userinfo the deeper rule is
    /// always the longer string. **Userinfo is the only lever**:
    /// `is_ancestor_or_self` ignores it, so a shallow rule can carry
    /// credentials and be far LONGER than a deep one that also covers the
    /// address. Here the shallow `omniverse://longuser:pw@h/team` is 30 bytes
    /// at depth 1 and the deep `omniverse://h/team/reports` is 26 at depth 2,
    /// so byte length and depth select opposite rules.
    ///
    /// That same property is why `validate_alias_rules` refuses a
    /// credential-bearing `from`, so this rule set is not installable and the
    /// ranking is asserted against `longest_matching_rule` directly. Both
    /// facts are asserted here, beside each other, so neither can be changed
    /// while leaving the other's rationale standing.
    ///
    /// A trailing-slash pair is deliberately not used instead: it ties on
    /// depth and falls through to declaration order, so the assertion would
    /// pin `max_by_key`'s last-maximum rather than the metric, and
    /// `node_rank`'s own doc says the tie-break is the caller's choice.
    #[test]
    fn a_deeper_scope_outranks_a_longer_spelling_of_a_shallower_one() {
        let shallow = url("omniverse://longuser:pw@h/team");
        let deep = url("omniverse://h/team/reports");
        let addr = url("omniverse://h/team/reports/q3.usd");
        assert!(shallow.as_str().len() > deep.as_str().len());
        assert!(address::node_segment_count(&deep) > address::node_segment_count(&shallow));

        let rules = vec![
            (shallow.clone(), url("backend:///shallow/")),
            (deep.clone(), url("backend:///deep/")),
        ];
        let refusal = validate_alias_rules(&rules)
            .expect_err("the credential the fixture needs is what the loader refuses");
        assert_eq!(refusal.code(), ErrorCode::InvalidArgument);
        assert!(
            refusal.message().contains("credentials"),
            "and it must be refused for the credential, not for something else: {}",
            refusal.message()
        );
        let (from, _) = longest_matching_rule(&rules, &addr).expect("a rule covers the address");
        assert_eq!(
            from.as_str(),
            deep.as_str(),
            "depth must decide, not byte length"
        );

        // Reversing the declaration order must not change the answer — the
        // point is the metric, not the tie-break.
        let reversed = vec![
            (deep.clone(), url("backend:///deep/")),
            (shallow, url("backend:///shallow/")),
        ];
        let (from, _) = longest_matching_rule(&reversed, &addr).expect("a rule covers the address");
        assert_eq!(
            from.as_str(),
            deep.as_str(),
            "the metric is order-independent"
        );
    }

    /// Selection and termination must rank on the SAME scale.
    ///
    /// A real root published as `omniverse://h/team` and an alias rule
    /// `from = omniverse://h/team/` name one node, so the real route owns the
    /// address and must interrupt the chain. Under the mixed scales that
    /// shipped — `node_rank` to select, `as_str().len()` to terminate —
    /// `17 >= 18` was false, the alias applied, and the request was rewritten
    /// away from the backend that owns it. Reversing the two slash spellings
    /// reversed the outcome, which is the tell.
    #[test]
    fn a_real_root_interrupts_an_alias_that_differs_only_by_a_slash() {
        let root = url("omniverse://h/team");
        let rules = vec![(url("omniverse://h/team/"), url("backend:///elsewhere/"))];
        assert!(
            root.as_str().len() < rules[0].0.as_str().len(),
            "the root must be the SHORTER spelling, or byte length would not misrank it"
        );

        let resolved = walk_chain(&rules, &url("omniverse://h/team/report.usd"), |_| {
            Some(Specificity::of(&root))
        })
        .expect("the walk terminates");
        assert!(
            resolved.hops.is_empty(),
            "the covering real root must interrupt the chain, but the alias applied and \
             rewrote the address to {}",
            resolved.address
        );
    }

    #[tokio::test]
    async fn a_case_insensitive_real_root_interrupts_the_async_alias_chain() {
        struct ReportedRoot {
            request: Url,
            root: RootInfo,
        }

        #[async_trait]
        impl Layer for ReportedRoot {
            fn name(&self) -> &str {
                "reported-root"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("reported-root", LayerType::Backend, false)
            }

            async fn root_info_for(
                &self,
                address: &Url,
                _cx: &Extensions,
                _cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                assert_eq!(address, &self.request);
                Ok(self.root.clone())
            }
        }

        let request = url("file:///c:/data/x");
        let from = url("file:///c:/");
        let to = url("backend:///elsewhere/");
        for case_insensitive in [false, true] {
            let mut root = bare_alias_root(&url("file:///C:/data/"));
            root.case_insensitive = case_insensitive;
            let inner = Arc::new(ReportedRoot {
                request: request.clone(),
                root,
            });
            let rules = RuleSet {
                aliases: vec![AliasRule {
                    id: ConnectionId("test-alias".to_string()),
                    from: from.clone(),
                    to: to.clone(),
                    source: AliasSource::Static {
                        layer: ConfigLayer::Programmatic,
                    },
                    display_name: None,
                    user_metadata: UserMetadata::new(),
                    derived_from: None,
                }],
            };
            validate_alias_rules(&rules.alias_pairs()).unwrap();
            let wrapper = AliasWrapper::new(
                "alias".to_string(),
                descriptor(ALIAS_KIND, LayerType::Wrapper, true),
                inner,
                rules,
            );

            let resolved = wrapper.resolve(&request, None).await.unwrap();
            if case_insensitive {
                assert_eq!(resolved.address, request);
                assert!(resolved.hops.is_empty());
            } else {
                assert_eq!(resolved.address, url("backend:///elsewhere/data/x"));
                assert_eq!(resolved.hops, vec![(from.clone(), to.clone())]);
            }
        }
    }
}

#[cfg(test)]
mod list_stream_tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::StreamExt as _;

    use super::*;

    struct ListingLayer {
        items: Vec<ObjectInfo>,
        streamed_prefix: Mutex<Option<Url>>,
        stream_opens: AtomicUsize,
    }

    #[async_trait]
    impl Layer for ListingLayer {
        fn name(&self) -> &str {
            "listing"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("listing", LayerType::Backend, false)
        }

        async fn list_stream(
            &self,
            request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            self.stream_opens.fetch_add(1, Ordering::SeqCst);
            *self.streamed_prefix.lock().unwrap() = Some(request.input.prefix);
            Ok(Box::pin(futures::stream::iter(
                self.items.clone().into_iter().map(Ok),
            )))
        }
    }

    fn item(address: &str) -> ObjectInfo {
        ObjectInfo::from((
            Url::parse(address).unwrap(),
            BackendItemInfo {
                kind: ObjectKind::File,
                ..BackendItemInfo::default()
            },
        ))
    }

    fn request(options: ListOptions) -> Request<ListRequest> {
        Request::new(ListRequest {
            prefix: Url::parse("alias:///public/").unwrap(),
            options,
        })
    }

    async fn wrapper(inner: LayerHandle) -> LayerHandle {
        AliasWrapperFactory::with_rules(AliasRules {
            aliases: vec![(
                Url::parse("alias:///public/").unwrap(),
                Url::parse("physical:///bucket/").unwrap(),
            )],
        })
        .create_wrapper("alias", &LayerConfig::new(), inner, None)
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn streaming_rewrites_the_prefix_and_projects_every_entry() {
        let inner = Arc::new(ListingLayer {
            items: vec![
                item("physical:///bucket/a"),
                item("physical:///bucket/sub/b"),
            ],
            streamed_prefix: Mutex::new(None),
            stream_opens: AtomicUsize::new(0),
        });
        let alias = wrapper(inner.clone()).await;

        let streamed = alias
            .list_stream(request(ListOptions::default()), None)
            .await
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>>>()
            .unwrap();

        assert_eq!(
            streamed
                .iter()
                .map(|info| info.address.as_str())
                .collect::<Vec<_>>(),
            vec!["alias:///public/a", "alias:///public/sub/b"],
            "streamed entries must never leak the physical namespace",
        );
        let physical_prefix = Url::parse("physical:///bucket/").unwrap();
        assert_eq!(
            *inner.streamed_prefix.lock().unwrap(),
            Some(physical_prefix),
        );
        assert_eq!(inner.stream_opens.load(Ordering::SeqCst), 1);
    }

    /// An alias from an S3 bucket's https endpoint to its `s3:` address maps
    /// both https spellings of a key onto the key. Results come back in the
    /// caller's own spelling of the listed prefix, without the caller's
    /// userinfo, and a child's own name is projected as listed.
    #[tokio::test]
    async fn an_https_alias_onto_a_key_scheme_keeps_the_callers_spelling() {
        for (prefix, expected) in [
            (
                "https://bucket.s3.us-west-2.amazonaws.com/a%2Bb/",
                [
                    "https://bucket.s3.us-west-2.amazonaws.com/a%2Bb/c+d",
                    "https://bucket.s3.us-west-2.amazonaws.com/a%2Bb/e",
                ],
            ),
            (
                "https://user:secret@bucket.s3.us-west-2.amazonaws.com/a+b/",
                [
                    "https://bucket.s3.us-west-2.amazonaws.com/a+b/c+d",
                    "https://bucket.s3.us-west-2.amazonaws.com/a+b/e",
                ],
            ),
        ] {
            let inner = Arc::new(ListingLayer {
                items: vec![item("s3://bucket/a+b/c+d"), item("s3://bucket/a+b/e")],
                streamed_prefix: Mutex::new(None),
                stream_opens: AtomicUsize::new(0),
            });
            let alias = AliasWrapperFactory::with_rules(AliasRules {
                aliases: vec![(
                    address::parse("https://bucket.s3.us-west-2.amazonaws.com/").unwrap(),
                    address::parse("s3://bucket/").unwrap(),
                )],
            })
            .create_wrapper("alias", &LayerConfig::new(), inner.clone(), None)
            .await
            .unwrap();
            let listed = alias
                .list_stream(
                    Request::new(ListRequest {
                        prefix: address::parse(prefix).unwrap(),
                        options: ListOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap()
                .collect::<Vec<_>>()
                .await
                .into_iter()
                .collect::<Result<Vec<_>>>()
                .unwrap();
            assert_eq!(
                inner
                    .streamed_prefix
                    .lock()
                    .unwrap()
                    .as_ref()
                    .map(Url::as_str),
                Some("s3://bucket/a+b/"),
                "{prefix} names the key prefix `a+b/`"
            );
            assert_eq!(
                listed
                    .iter()
                    .map(|info| info.address.as_str())
                    .collect::<Vec<_>>(),
                expected,
                "{prefix}"
            );
        }
    }

    /// The retired `visibility` key fails closed even when the alias source is
    /// injected via `with_rules`. Gating the refusal inside the config-parsing
    /// branch let a bespoke stack build while silently dropping the key that
    /// the TOML path rejects; the check runs before the source is chosen.
    #[tokio::test]
    async fn injected_rules_still_refuse_a_retired_visibility_key() {
        let inner: LayerHandle = Arc::new(ListingLayer {
            items: Vec::new(),
            streamed_prefix: Mutex::new(None),
            stream_opens: AtomicUsize::new(0),
        });
        let mut config = LayerConfig::new();
        config.insert(
            "visibility".to_string(),
            ConfigValue::Toml(
                "[[visibility]]\naddress = \"file:///srv/\"\nvisibility = \"suppressed\"\n"
                    .to_string(),
            ),
        );
        let error = match AliasWrapperFactory::with_rules(AliasRules {
            aliases: vec![(
                Url::parse("alias:///public/").unwrap(),
                Url::parse("physical:///bucket/").unwrap(),
            )],
        })
        .create_wrapper("alias", &config, inner, None)
        .await
        {
            Ok(_) => panic!("an injected-rules build must still refuse `visibility`"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        assert!(
            error.message().contains("visibility"),
            "the refusal must name the offending key: {}",
            error.message()
        );
    }
}

#[cfg(test)]
mod change_stream_tests {
    use super::*;

    #[tokio::test]
    async fn projection_preserves_pull_and_push_forms_and_frames() {
        for push in [false, true] {
            let from = Url::parse("alias:///public/").unwrap();
            let to = Url::parse("physical:///bucket/").unwrap();
            let frames = vec![
                Ok(ChangeEvent::Opened),
                Ok(ChangeEvent::Object {
                    address: to.join("item").unwrap(),
                    kind: ChangeKind::Created,
                    etag: Some("etag".into()),
                    version: None,
                    size: Some(7),
                    mtime: None,
                    at: std::time::SystemTime::UNIX_EPOCH,
                }),
                Ok(ChangeEvent::Lapsed { since: None }),
                Err(Error::new(ErrorCode::Transient, "watch failed")),
            ];
            let stream = if push {
                ChangeStream::from_stream(futures::stream::iter(frames))
            } else {
                ChangeStream::from_iter(frames.into_iter())
            };
            let projected =
                project_change_stream(Projection::of_hops(&[(from.clone(), to)]), stream);
            assert_eq!(projected.is_push(), push);
            let mut events = projected.into_stream();
            assert!(matches!(
                events.next().await.unwrap().unwrap(),
                ChangeEvent::Opened
            ));
            let ChangeEvent::Object {
                address,
                kind,
                etag,
                size,
                ..
            } = events.next().await.unwrap().unwrap()
            else {
                panic!("expected object event");
            };
            assert_eq!(address, from.join("item").unwrap());
            assert_eq!(kind, ChangeKind::Created);
            assert_eq!(etag.as_deref(), Some("etag"));
            assert_eq!(size, Some(7));
            assert!(matches!(
                events.next().await.unwrap().unwrap(),
                ChangeEvent::Lapsed { since: None }
            ));
            let error = events.next().await.unwrap().unwrap_err();
            assert_eq!(error.code(), ErrorCode::Transient);
            assert_eq!(error.message(), "watch failed");
            assert!(events.next().await.is_none());
        }
    }
}
