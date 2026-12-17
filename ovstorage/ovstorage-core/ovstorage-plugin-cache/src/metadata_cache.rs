// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `MetadataCacheWrapper` provides `stat`/`list` caching over [`MetadataCache`],
//! list-backed stat for opted-in routes, principal-scoped cache keys, and a
//! complete bypass for broker-resolved OAuth metadata, with parent-prefix
//! invalidation on mutations and watch-event invalidation on
//! `watch_directory` streams.
//!
//! Rows record the root's case-matching rule at fill time. If a root changes
//! that rule at runtime, existing rows keep their old `case_folded` marker
//! until TTL expiry or invalidation, the same TTL-bounded staleness as other
//! runtime reconfiguration. Folded rows and listing-derived rows also carry
//! their producing root: when either the row or selected root folds, a cached
//! answer is valid only when the requested address selects that producing root.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use ovstorage_cache::metadata::*;

use crate::layers::{METADATA_CACHE_KIND, descriptor};
use crate::notification_drain::{
    CacheWatchState, CommitRegistrar, GapSweepStream, MANAGED_NOTIFICATION_DRAIN_EXTENSION,
    parse_watch_invalidation,
};
use crate::*;

use super::{cache_config_field, config_u64, ext};

/// [`WrapperFactory`] for the `metadata_cache` wrapper kind
/// ([`METADATA_CACHE_KIND`]).
#[derive(Default)]
pub struct MetadataCacheWrapperFactory {
    /// When set, created wrappers reuse a host-owned cache instance rather than
    /// building one from config.
    cache: Option<Arc<MetadataCache>>,
}

impl MetadataCacheWrapperFactory {
    /// Build a factory whose wrappers reuse `cache`, ignoring the
    /// `max_entries`/`ttl_seconds` config keys.
    pub fn with_cache(cache: Arc<MetadataCache>) -> Self {
        Self { cache: Some(cache) }
    }
}

#[async_trait]
impl WrapperFactory for MetadataCacheWrapperFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = descriptor(METADATA_CACHE_KIND, LayerType::Wrapper, false);
        descriptor.config_schema = vec![
            cache_config_field(
                "max_entries",
                "Max entries",
                ConfigFieldKind::Integer,
                false,
                "Optional cap on cached metadata entries (evicts least-recently-used beyond it)",
            ),
            cache_config_field(
                "ttl_seconds",
                "TTL seconds",
                ConfigFieldKind::Integer,
                false,
                "Optional time-to-live for cached metadata entries, in seconds",
            ),
            cache_config_field(
                "watch_invalidation",
                "Watch invalidation",
                ConfigFieldKind::Bool,
                false,
                "Open background watches for watch-capable roots and invalidate cached metadata \
                 on out-of-band changes (default false)",
            ),
        ];
        descriptor
    }

    async fn create_wrapper(
        &self,
        name: &str,
        config: &LayerConfig,
        inner: LayerHandle,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let cache = match &self.cache {
            Some(cache) => cache.clone(),
            None => {
                let mut cache_config = MetadataCacheConfig::default();
                if let Some(value) = config.get("max_entries") {
                    cache_config.max_entries = Some(config_u64(value, "max_entries")? as usize);
                }
                if let Some(value) = config.get("ttl_seconds") {
                    cache_config.ttl_seconds = Some(config_u64(value, "ttl_seconds")?);
                }
                let cache = Arc::new(MetadataCache::new(&cache_config));
                cache.spawn_ttl_sweeper(Duration::from_secs(60));
                cache
            }
        };
        let watch_invalidation = parse_watch_invalidation(config)?;
        let watch_inner = inner.clone();
        let wrapper = Arc::new(MetadataCacheWrapper {
            name: name.to_string(),
            descriptor: self.descriptor(),
            watch_state: CacheWatchState::new(watch_invalidation),
            inner,
            cache,
        });
        // Own the notification drains here so they travel with the cache layer
        // (host-agnostic). Held `Weak` so a drain never pins the wrapper;
        // each pulls this layer's own `watch_directory` (invalidating this cache
        // and, through the stacked wrappers below, the caches beneath it).
        let sweep_cache = Arc::clone(&wrapper.cache);
        wrapper.watch_state.start(
            wrapper.clone() as Arc<dyn Layer>,
            watch_inner,
            watch_invalidation,
            Arc::new(move |prefix| {
                sweep_cache.invalidate_prefix(prefix);
                sweep_cache.invalidate_lists_containing(prefix);
            }),
        );
        Ok(wrapper)
    }
}

/// Caches `stat` and `list` metadata. Within each caller's scope, rows are
/// keyed by address and `versioned_address`. A row answers only requests with
/// the same flag because a flagged answer may describe the version its pin names.
/// A non-directory `stat` hits when the row holds every requested field.
/// A listing fills a `List` row and per-file `Stat` rows. Each file covers the
/// root's `list_entry_fields` plus requested fields it supplied. A direct stat
/// includes previously stored fields and the root's `stat_fields`. If access
/// to the wider set fails, the cache can retry with the required fields.
/// A successful caller watch open invalidates rows at and under the watched
/// prefix and listings containing it before the stream is returned.
/// Mutations (`write`/`write_stream`/`delete`/`copy`/`rename`/
/// `create_directory`/`delete_directory`/`update_metadata`/`continue_write`)
/// invalidate affected addresses and containing listings on success, error,
/// or future drop.
/// `delete_directory` also sweeps its subtree on exit. `rename` sweeps source
/// and destination subtrees on exit, and `copy` sweeps the destination subtree
/// on exit, even when it returns `WriteStep::Redirects`. Every `continue_write`
/// sweeps the subtree rooted at its request address on terminal success, error,
/// or future drop, whether it continues an ordinary write or a copy. A successful
/// `continue_write` returning `WriteStep::Redirects` skips invalidation. For a
/// redirected copy, destination rows refilled after the copy's exit sweep thus
/// remain cached through intermediate redirects; a terminal, failed, or dropped
/// continuation sweeps them again.
/// These sweeps do not check object kind: if a backend allows `foo` and
/// `foo/bar` to coexist, a sweep at `foo` also evicts cached descendants under
/// `foo/`.
///
/// A parent listing can answer an eligible stat miss when it covers the
/// requested fields. On routes that opt in via `wants_list_backed_stat`, a
/// stat with `versioned_address` clear may fetch a fresh listing for this.
///
/// `stat` requests carrying [`ext::RESOLVED_OAUTH_CREDENTIAL`] bypass every
/// metadata-cache lookup and fill. Principal scoping prevents cross-principal
/// reuse, but it cannot represent credential revocation or replacement within
/// one principal's slot. Delegating these requests ensures a later request
/// after revocation cannot reuse metadata obtained with the prior bearer. The
/// matching `list` guard is forward-looking: it protects any caller that stamps
/// the reference, while the broker currently propagates it only through
/// `stat`, `read`, and `materialize`.
///
/// **Staleness contract.** Cached entries carry the full `ObjectInfo` a
/// principal saw at fill time — including principal-specific
/// `effective_permissions` — and invalidation is mutation/watch-driven only.
/// A pure policy change (no data mutation) therefore keeps serving the
/// pre-change metadata until the entry's TTL expires. A policy-epoch key
/// component can tighten this
/// once the policy epoch travels in request extensions.
struct MetadataCacheWrapper {
    name: String,
    descriptor: LayerKindDescriptor,
    watch_state: CacheWatchState,
    inner: LayerHandle,
    cache: Arc<MetadataCache>,
}

/// Invalidates metadata when a mutation exits, including errors and dropped
/// futures. Arm before delegating to the inner layer.
///
/// A failed mutation is ambiguous: a timeout can arrive after the backend has
/// committed, and this layer cannot distinguish that from a clean refusal.
/// Discarding cached metadata costs a refetch; keeping it can serve stale data.
/// Do not disarm on clean-looking error codes: they do not prove that nothing
/// changed. Only a successful mid-flight `continue_write` redirect guarantees
/// that the object remains unchanged.
struct InvalidationGuard<'a> {
    cache: &'a MetadataCache,
    addresses: Vec<Url>,
    subtrees: Vec<Url>,
    armed: bool,
}

impl<'a> InvalidationGuard<'a> {
    fn arm(cache: &'a MetadataCache, addresses: Vec<Url>) -> Self {
        Self {
            cache,
            addresses,
            subtrees: Vec::new(),
            armed: true,
        }
    }

    fn with_subtree(mut self, subtree: Url) -> Self {
        self.subtrees.push(subtree);
        self
    }

    /// Preserve metadata only for an unchanged, mid-flight redirect step.
    fn disarm_unchanged(&mut self) {
        self.armed = false;
    }
}

impl Drop for InvalidationGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // These synchronous, infallible operations use a non-poisoning mutex
        // and fence fills that began before invalidation.
        for address in &self.addresses {
            self.cache.invalidate_address(address);
            self.cache.invalidate_lists_containing(address);
        }
        for subtree in &self.subtrees {
            self.cache.invalidate_prefix(subtree);
        }
    }
}

/// Outcome of the list-backed stat probe. `Found`/`NotFound` are
/// authoritative: a cached or freshly fetched parent listing answers the stat
/// without asking the backend; `NotFound` becomes the stat's error.
/// `Unavailable` falls through to the direct backend stat.
enum ListBackedStat {
    Found(Box<ObjectInfo>),
    NotFound,
    Unavailable,
}

impl MetadataCacheWrapper {
    /// The cache scope of a request: the principal carried in the
    /// [`ext::PRINCIPAL_ID`] extension, or `None` for anonymous /
    /// single-identity hosts. The encoding is injective by
    /// construction — valid UTF-8 ids scope as `s:<id>`, anything else as
    /// `b:<hex>` — so two distinct principal byte strings can never collapse
    /// into one scope (lossy decoding would map every invalid byte to
    /// U+FFFD, merging distinct malformed ids), and neither class can
    /// collide with the other or with anonymous.
    fn principal_of(extensions: &Extensions) -> Option<String> {
        extensions
            .get(ext::PRINCIPAL_ID)
            .map(|bytes| match std::str::from_utf8(bytes) {
                Ok(id) => format!("s:{id}"),
                Err(_) => {
                    let mut encoded = String::with_capacity(2 + bytes.len() * 2);
                    encoded.push_str("b:");
                    for byte in bytes {
                        use std::fmt::Write as _;
                        let _ = write!(encoded, "{byte:02x}");
                    }
                    encoded
                }
            })
    }

    /// Fill the `List` entry + per-file `Stat` entries from a complete listing
    /// under `principal`'s scope when the options are cacheable.
    /// `observed_generation` is the cache generation the caller read before
    /// its upstream listing began; a row an intervening invalidation covers
    /// is skipped. Returns whether any row of the page was retained, for the
    /// same reason [`MetadataCache::insert`] reports it: a caller keying watch
    /// bookkeeping on the fill needs to know the cache is actually holding
    /// something.
    fn store_list(
        &self,
        prefix: &Url,
        options: &ListOptions,
        items: &[ObjectInfo],
        principal: Option<&str>,
        observed_generation: u64,
        root: &RootInfo,
    ) -> bool {
        store_list(
            &self.cache,
            &self.watch_state.registrar(),
            prefix,
            options,
            items,
            principal,
            observed_generation,
            root,
        )
    }
}

/// Whether a listing's `File` entry can stand in for a `stat` of the object:
/// it reports at least one of the etag, the size and the modification time.
///
/// A listing protocol may name an object without describing it (the
/// Omniverse Storage Service's `ListItem.resource_info` is optional), and the
/// plugin then emits a bare entry. That entry still proves the object exists,
/// so the page keeps it and absence answers stand, but it carries nothing a
/// `stat` reports: serving it as one would hand the caller an object with no
/// identity where the backend's `stat` has one. Such an entry neither seeds a
/// `Stat` row nor answers a list-backed stat; the stat delegates.
fn lists_stat_facts(entry: &ObjectInfo) -> bool {
    entry.etag.is_some() || entry.size.is_some() || entry.mtime.is_some()
}

/// An alias projection exposes its public prefix, not the terminal file
/// identity. Unscoped projections cannot prove that a cached row still belongs
/// to the same target after an alias is retargeted, so they remain uncached.
fn root_supports_cached_metadata(root: &RootInfo) -> bool {
    !ovstorage_plugin::has_unknown_case_rule(root)
        && !(ovstorage_plugin::is_unscoped_file_root(root)
            && (root.alias_state.is_some() || matches!(root.source, RouteSource::Alias { .. })))
}

/// [`MetadataCacheWrapper::store_list`] as a free function, so a listing that
/// completes after `list_stream` returned can fill the cache without a layer
/// to call.
///
/// Every insert is fenced on `observed_generation`, read before the upstream
/// listing began: the deferred completion is exactly the fill that can outlive
/// an invalidation (a caller's `invalidate_cached_metadata_subtree` sweep, a
/// mutation, a watch event) and re-store rows the invalidation just removed,
/// to be served until TTL.
///
/// Returns whether any row of the page was retained.
#[allow(clippy::too_many_arguments)]
fn store_list(
    cache: &MetadataCache,
    registrar: &CommitRegistrar,
    prefix: &Url,
    options: &ListOptions,
    items: &[ObjectInfo],
    principal: Option<&str>,
    observed_generation: u64,
    root: &RootInfo,
) -> bool {
    {
        let case_folded = root.case_insensitive;
        if !root_supports_cached_metadata(root)
            || !crate::routing::list_is_cacheable(prefix, options)
        {
            return false;
        }
        let flags = CostFlags {
            fields: root.capabilities.list_entry_fields,
        };
        // The DIRECTORY spelling of the node, so `list docs` and `list docs/`
        // share one row. They return the same page — the trailing slash is not
        // part of node identity — and the list-backed stat lookup below
        // derives its parent with the slash, so keying on the caller's
        // spelling wrote a row nothing could read.
        let dir = if case_folded {
            folded_list_key_address(prefix)
        } else {
            ovstorage_layer::node_spellings(prefix).1
        };
        let mut rows = Vec::with_capacity(1 + items.len());
        rows.push((
            MetadataCacheKey {
                case_folded,
                kind: MetadataKind::List,
                principal_id: principal.map(str::to_string),
                address: dir.clone(),
                credential_scope: credential_scope(prefix),
                versioned_address: options.versioned_address,
            },
            MetadataCachePayload::List(items.to_vec()),
        ));
        for item in items {
            // A bare entry stays in the page above but seeds no `Stat` row:
            // see [`lists_stat_facts`].
            if item.kind == ObjectKind::File && lists_stat_facts(item) {
                rows.push((
                    MetadataCacheKey {
                        case_folded,
                        kind: MetadataKind::Stat,
                        principal_id: principal.map(str::to_string),
                        address: if case_folded {
                            folded_key_address(&item.address)
                        } else {
                            ovstorage_layer::node_address(&item.address)
                        },
                        // The scope of the REQUEST, exactly as the `List` row
                        // above takes it — never the entry's own address. A
                        // listing entry is synthesized by the plugin from the
                        // configured root and carries no userinfo, so scoping
                        // on it writes every per-item row under `None`: an
                        // anonymous `stat` would read a row a credentialed
                        // caller's listing filled, and that caller's own later
                        // `stat` — which keys on its address's digest — would
                        // miss it. What a row may be shown for is decided by
                        // the credential the backend answered under, and only
                        // the request carries that.
                        credential_scope: credential_scope(prefix),
                        versioned_address: options.versioned_address,
                    },
                    MetadataCachePayload::Stat(item.clone()),
                ));
            }
        }
        // One call for the whole page: the page insert takes the state lock
        // once and replays the raced fence window once, instead of once per
        // row, and its outcome is one line — the prefix is what makes the
        // line actionable anyway.
        let outcome = cache.insert_listing_if_current_with_producing_root(
            &dir,
            rows,
            flags,
            options.fields,
            observed_generation,
            Some(ProducingRoot {
                root: Arc::new(root.root.clone()),
                unscoped_file: ovstorage_plugin::is_unscoped_file_root(root),
            }),
        );
        // `fenced` and `stored` are independent: a node invalidation of one
        // file during the listing fences that file's row while the rest of
        // the page stores. The line names which of the two happened.
        if outcome.fenced && outcome.stored {
            tracing::debug!(
                target: "ovstorage.metadata_cache",
                prefix = %redacted_key_address(prefix.as_str()),
                "metadata cache list fill partially dropped: one or more rows invalidated while the listing was in flight"
            );
        } else if outcome.fenced {
            tracing::debug!(
                target: "ovstorage.metadata_cache",
                prefix = %redacted_key_address(prefix.as_str()),
                "metadata cache list fill dropped: invalidated while the listing was in flight"
            );
        }
        // Registered AFTER the inserts, and only if one of them stuck.
        //
        // Registration and storage share a predicate here: a page with no
        // retained entry has nothing for a watch to keep fresh. The
        // cacheability test alone cannot deliver that, because `insert` drops a
        // payload larger than the whole budget, so a cacheable page can still
        // store nothing. A directory-only page over the budget stores neither
        // the list nor any per-file row, and registering it would spend one of
        // `MAX_CANDIDATE_SCOPES` on a directory the cache is not holding.
        //
        // `stored` is an OR across the page rather than the list's own
        // outcome: an oversized listing whose per-file stat rows fit leaves
        // exactly the entries a watch on this prefix protects.
        if outcome.stored {
            registrar.note_cached(prefix);
        }
        outcome.stored
    }
}

impl MetadataCacheWrapper {
    /// A nested folding root can own an address spelled exactly like an entry
    /// in its exact parent's listing. Require the producing root whenever
    /// either side folds; exact-to-exact reuse does not require that match.
    /// Compare root spellings exactly: folding the root ID conflates routes.
    /// Discovery also runs a confined file root's realpath check; a refusal
    /// must reach the backend for its error.
    fn matches_producing_root(
        root: &RootInfo,
        producing_root: Option<&ProducingRoot>,
        case_folded: bool,
    ) -> bool {
        if !root_supports_cached_metadata(root)
            || matches!(
                root.alias_state,
                Some(ref state) if !matches!(state, ovstorage_plugin::AliasState::Live)
            )
        {
            return false;
        }
        if let Some(producing) = producing_root
            && producing.unscoped_file
        {
            return ovstorage_plugin::is_unscoped_file_root(root)
                && (!case_folded || root.case_insensitive)
                && producing.root.as_ref() == &root.root;
        }
        if !case_folded && !root.case_insensitive {
            return true;
        }
        (!case_folded || root.case_insensitive)
            && producing_root.map(|p| p.root.as_ref()) == Some(&root.root)
    }

    async fn row_belongs_to(
        &self,
        address: &Url,
        producing_root: Option<&ProducingRoot>,
        case_folded: bool,
        cx: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> bool {
        self.inner
            .root_info_for(address, cx, cancel)
            .await
            .is_ok_and(|root| Self::matches_producing_root(&root, producing_root, case_folded))
    }

    /// Drop every row at and below `prefix`.
    ///
    /// `invalidate_lists_containing` as well as `invalidate_prefix`: a listing
    /// held ABOVE the swept prefix names entries inside it, so dropping only
    /// the subtree would leave a parent listing asserting the contents of a
    /// directory the caller just asked to forget.
    fn clear_subtree(&self, prefix: &Url) {
        self.cache.invalidate_prefix(prefix);
        self.cache.invalidate_lists_containing(prefix);
    }

    /// Answer eligible direct-stat misses from a parent listing: use the
    /// cached listing when it covers the requested fields. A route that opts
    /// in via `wants_list_backed_stat` can also supply a fresh listing when
    /// its declared listing fields cover the request.
    /// The route/capability gate reads `inner.root_info_for(parent)`. Because
    /// this wrapper sits below the address wrappers, parent prefixes are
    /// already in post-alias physical space.
    ///
    /// The second element reports whether the parent listing is held by the
    /// cache — already cached, or freshly fetched and retained by the fenced
    /// page insert. `stat` gates its watch bookkeeping on it exactly as the
    /// direct-stat arm gates on [`FencedInsert::Stored`]: a fenced or
    /// oversized fill leaves nothing for a watch to keep fresh, and
    /// registering it would spend a candidate scope on a directory the cache
    /// is not holding.
    async fn stat_from_parent_list(
        &self,
        request: &Request<StatRequest>,
        requested: CostFlags,
        cancel: Option<CancellationToken>,
    ) -> (ListBackedStat, bool) {
        let addr = &request.input.address;
        // Version-selected URLs never answer from a listing: a query or
        // fragment pin here, a `;` version suffix on the name below.
        if addr.query().is_some() || addr.fragment().is_some() {
            return (ListBackedStat::Unavailable, false);
        }
        // Directory-form stats always delegate: the RFC narrows list-backed
        // eligibility to unversioned, non-directory object requests, and
        // listing entries spell subdirectory addresses backend-dependently
        // (with or without a trailing slash), so a listing can never answer
        // a directory stat authoritatively.
        if address::is_directory(addr) {
            return (ListBackedStat::Unavailable, false);
        }
        let Some((parent, name)) = address::parent_and_name(addr) else {
            return (ListBackedStat::Unavailable, false);
        };
        // A `;` in the name delegates as well. The Omniverse Storage Service
        // spells a version as a path suffix (`dir/file.usd;2`): the parent
        // listing holds only the live `file.usd`, so answering from it would
        // turn an existing version into an authoritative `NotFound`. The name
        // is percent-decoded, so an escaped `%3B` delegates too. Delegating
        // is always correct, only slower, on a backend whose object names
        // merely contain a `;`.
        if name.contains(&b';') {
            return (ListBackedStat::Unavailable, false);
        }
        // A cached parent listing must match versioned_address and cover the requested fields.
        // The requested address can select a nested folding root even when
        // the parent is exact, so validate the page's producing root too.
        let principal = Self::principal_of(&request.extensions);
        let list_key = MetadataCacheKey {
            case_folded: false,
            kind: MetadataKind::List,
            principal_id: principal.clone(),
            // The same directory spelling `store_list` writes, so a page the
            // caller's own list cached is found whichever spelling they used.
            address: ovstorage_layer::node_spellings(&parent).1,
            credential_scope: credential_scope(&parent),
            versioned_address: request.input.options.versioned_address,
        };
        let folded_list_key = MetadataCacheKey {
            case_folded: true,
            address: folded_list_key_address(&parent),
            ..list_key.clone()
        };
        let mut miss = MetadataLookup::Miss;
        let mut row_rejected = false;
        for key in [&list_key, &folded_list_key] {
            let (lookup, producing_root) = self
                .cache
                .probe_list_for_stat_with_producing_root(key, requested, addr);
            if matches!(lookup, MetadataLookup::Hit(_)) {
                if (key.case_folded || producing_root.is_some())
                    && !self
                        .row_belongs_to(
                            addr,
                            producing_root.as_ref(),
                            key.case_folded,
                            &request.extensions,
                            cancel.clone(),
                        )
                        .await
                {
                    row_rejected = true;
                    continue;
                }
                MetadataCache::record_lookup(key, &lookup);
                let answer = match lookup {
                    MetadataLookup::Hit(MetadataCachePayload::Stat(info)) => {
                        Self::listed_file_stat(info, addr, requested)
                    }
                    MetadataLookup::Hit(MetadataCachePayload::List(items)) => {
                        Self::find_in_page(&items, addr, key.case_folded, requested)
                    }
                    _ => continue,
                };
                return (answer, true);
            }
            if let MetadataLookup::Narrower { stored } = lookup {
                miss = MetadataLookup::Narrower { stored };
            }
        }
        MetadataCache::record_lookup(&list_key, &miss);
        if row_rejected {
            return (ListBackedStat::Unavailable, false);
        }
        // A request for a version pin can reuse a matching page, but a fresh
        // parent listing uses default options.
        if request.input.options.versioned_address {
            return (ListBackedStat::Unavailable, false);
        }
        // A root that serves the address but starts below its parent means
        // the parent is served by another route, whose listing cannot answer
        // for the object. Reading that from the no-wait lookup keeps the
        // shortcut from waiting on a parent lookup the stat itself would not
        // make (a Router holds a lookup whose only route is an anonymous
        // fallback while a connection settles). When the lookup declines,
        // the held lookup of the parent below decides instead.
        if let Some(Ok(own)) = self.inner.root_info_for_cached(addr, &request.extensions)
            && address::root_covers(&own, addr)
            && !address::root_covers(&own, &parent)
        {
            return (ListBackedStat::Unavailable, false);
        }
        let Ok(root) = self
            .inner
            .root_info_for(&parent, &request.extensions, cancel.clone())
            .await
        else {
            return (ListBackedStat::Unavailable, false);
        };
        if !root_supports_cached_metadata(&root) {
            return (ListBackedStat::Unavailable, false);
        }
        let listing_fields = CostFlags {
            fields: root.capabilities.list_entry_fields,
        };
        if !root.capabilities.supports_list
            || !root.capabilities.wants_list_backed_stat
            || !listing_fields.covers(requested)
        {
            return (ListBackedStat::Unavailable, false);
        }
        let list = Request {
            extensions: request.extensions.clone(),
            input: ListRequest {
                prefix: parent.clone(),
                options: ListOptions::default(),
            },
        };
        // The listing is collected only up to what the cache could hold: a
        // directory larger than the whole budget is never stored, and a
        // partial listing cannot answer a stat authoritatively either way.
        // The generation is read before the listing is issued, so an
        // invalidation racing the fetch fences the fill below.
        let observed_generation = self.cache.generation();
        let items = match self.inner.list_stream(list, cancel.clone()).await {
            Ok(stream) => {
                match collect_complete_list_stream(stream, self.cache.max_entries()).await {
                    Ok(items) => items,
                    Err(_) => return (ListBackedStat::Unavailable, false),
                }
            }
            Err(_) => return (ListBackedStat::Unavailable, false),
        };
        // Fill the cache exactly as a caller-issued list would, so sibling
        // stats hit and the usual mutation invalidation applies.
        let stored = self.store_list(
            &parent,
            &ListOptions::default(),
            &items,
            principal.as_deref(),
            observed_generation,
            &root,
        );
        // Either the parent or a nested root can fold onto this request.
        // Keep the page, but validate the object's route before using its
        // metadata or an authoritative miss.
        let producing = ProducingRoot {
            root: Arc::new(root.root.clone()),
            unscoped_file: is_unscoped_file_root(&root),
        };
        if !self
            .row_belongs_to(
                addr,
                Some(&producing),
                root.case_insensitive,
                &request.extensions,
                cancel,
            )
            .await
        {
            return (ListBackedStat::Unavailable, stored);
        }
        (
            Self::find_in_page(&items, addr, root.case_insensitive, requested),
            stored,
        )
    }

    /// A listed `File` entry answers the stat only when it reports a stat
    /// fact at all and carries each of the size, modification time and etag
    /// the request names (see [`listed_stat_facts_missing`]); otherwise the
    /// stat delegates.
    fn listed_file_stat(mut info: ObjectInfo, addr: &Url, requested: CostFlags) -> ListBackedStat {
        if !lists_stat_facts(&info)
            || requested
                .fields
                .intersects(listed_stat_facts_missing(&info))
        {
            return ListBackedStat::Unavailable;
        }
        info.address = addr.clone();
        ListBackedStat::Found(Box::new(info))
    }

    /// A three-way scan, because "no `File` here" and "nothing here" are
    /// different answers.
    ///
    /// - A `File` at the address under the row's case rule answers the stat,
    ///   unless it is a bare entry with no etag, size or modification time,
    ///   which delegates (see [`lists_stat_facts`]).
    /// - A **directory-like** entry naming the same node delegates. The two
    ///   spellings of a node are one node, and a listing entry does not carry
    ///   what a directory `stat` returns, so the cache defers instead of
    ///   answering. Without this branch a directory the very same listing
    ///   reported came back as an authoritative `NotFound` that never reached
    ///   the backend — reachable today, because the file backend emits
    ///   slashless directory addresses.
    /// - Absent is `NotFound`. A cached listing is always complete: only a
    ///   stream that ended naturally is stored.
    ///
    /// Both matches use the row's case rule. The `File` match preserves the
    /// trailing slash while the directory match is node-aware. A flat store
    /// can hold both an object `docs` and a slash-terminated object `docs/`
    /// with content, which the backend classifies as two files. Answering a
    /// stat of one with the metadata of the other would report the wrong size
    /// and etag. A
    /// directory entry carries no such payload to confuse, so widening that
    /// side only turns a wrong answer into a delegation.
    ///
    /// What the `File` match does drop is **userinfo**, via
    /// [`ovstorage_layer::node_address`], and that is not a widening: a
    /// caller's credentials are not part of what an address names anywhere else
    /// in the stack, and a plugin synthesizes its listing entries from the
    /// configured root, which carries none. A whole-`Url` comparison makes
    /// `stat s3://caller@bucket/key` miss the entry the very same page holds,
    /// and a complete page turns that miss into an authoritative `NotFound`
    /// that never reaches the backend.
    fn find_in_page(
        items: &[ObjectInfo],
        addr: &Url,
        case_folded: bool,
        requested: CostFlags,
    ) -> ListBackedStat {
        // Two passes, because one loop would let page order decide. A flat
        // store can list both an object `docs` and a marker `docs/`, and with a
        // single loop whichever the plugin emitted first would win: the same
        // stat answers from cache or delegates depending on nothing the caller
        // can see.
        if let Some(item) = listed_file(items, addr, case_folded) {
            return Self::listed_file_stat(item.clone(), addr, requested);
        }
        let folded_addr = case_folded.then(|| ovstorage_layer::address::case_fold_path(addr));
        let directory_addr = folded_addr.as_ref().unwrap_or(addr);
        for item in items {
            if item.kind != ObjectKind::File {
                let folded_item =
                    case_folded.then(|| ovstorage_layer::address::case_fold_path(&item.address));
                let item_addr = folded_item.as_ref().unwrap_or(&item.address);
                if ovstorage_layer::node_key(item_addr) == ovstorage_layer::node_key(directory_addr)
                {
                    return ListBackedStat::Unavailable;
                }
            }
        }
        // On a scheme whose escapes are significant, an entry spelled `a+b`
        // and a request for `a%2Bb` are two addresses, but behind an alias
        // that maps an http(s) namespace onto a key scheme they are one key.
        // A page cannot prove that object absent, so the backend answers.
        if ovstorage_layer::keeps_reserved_escapes(addr.scheme()) {
            let decoded = |url: &Url| {
                // The row's case rule applies here too: on a case-folded root
                // `A+B` and `a%2Bb` are one key.
                let folded = case_folded.then(|| ovstorage_layer::address::case_fold_path(url));
                let url = folded.as_ref().unwrap_or(url);
                let key = ovstorage_plugin::address::key(url);
                (
                    url.host_str().map(str::to_owned),
                    url.port(),
                    url.query().map(str::to_owned),
                    key.strip_suffix(b"/")
                        .map_or_else(|| key.clone(), <[u8]>::to_vec),
                )
            };
            let requested = decoded(addr);
            if items.iter().any(|item| decoded(&item.address) == requested) {
                return ListBackedStat::Unavailable;
            }
        }
        ListBackedStat::NotFound
    }
}

#[async_trait]
impl Layer for MetadataCacheWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    /// Slots with no metadata-cache interaction delegate to `inner` via the
    /// trait defaults.
    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        self.inner_layer()?.root_info_for_cached(url, cx)
    }

    /// The same rows the `Lapsed` and gap handlers drop, so a lifecycle sweep
    /// leaves this cache in the state a lapse would.
    ///
    /// Bottom-up: forward first, clear this cache last. With another metadata
    /// cache below (a router's child stack carries its own), clearing this
    /// cache first opens a window where a miss here refills from the
    /// still-stale lower cache under a generation read after this cache's
    /// clear — a fill the fence cannot drop, served until TTL. Clearing last,
    /// any fill sourced below either began before this cache's clear (fenced
    /// by [`MetadataCache::insert_if_current`]) or reads a subtree already
    /// swept.
    fn invalidate_cached_subtree(&self, prefix: &Url) {
        if let Some(inner) = self.inner_layer() {
            inner.invalidate_cached_subtree(prefix);
        }
        self.clear_subtree(prefix);
    }

    /// The caller-driven sweep clears exactly what the lifecycle sweep does:
    /// every row this cache holds is metadata, so the narrower scope costs it
    /// nothing. The difference is what it does NOT reach — a byte cache below
    /// keeps its bytes, which is the whole point of the separate hook. The
    /// order is the lifecycle sweep's, and for its reason: clear this cache
    /// only after everything below it is clean.
    fn invalidate_cached_metadata_subtree(&self, prefix: &Url) {
        if let Some(inner) = self.inner_layer() {
            inner.invalidate_cached_metadata_subtree(prefix);
        }
        self.clear_subtree(prefix);
    }

    fn supports_buffered_write_capture(&self) -> bool {
        self.inner.supports_buffered_write_capture()
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        // A broker-resolved OAuth credential can make metadata depend on a
        // bearer that is revoked or replaced independently of this cache's
        // mutation/watch invalidation. Principal scoping alone cannot express
        // that credential epoch, so bypass the Stat cache and list-backed
        // fallback completely, including fills.
        if request
            .extensions
            .get(ext::RESOLVED_OAUTH_CREDENTIAL)
            .is_some()
        {
            return self.inner.stat(request, cancel).await;
        }
        let address = request.input.address.clone();
        if request.extensions.get(ext::FRESH_STAT).is_some() {
            // Drop rows that predate the backend stat even if it fails.
            let result = self.inner.stat(request, cancel).await;
            self.cache.invalidate_address(&address);
            self.cache.invalidate_lists_containing(&address);
            return result;
        }
        let requested = CostFlags::from(&request.input.options);
        let cache_keys = crate::routing::stat_is_cacheable(&address).then(|| {
            let exact = MetadataCacheKey {
                case_folded: false,
                kind: MetadataKind::Stat,
                principal_id: Self::principal_of(&request.extensions),
                address: ovstorage_layer::node_address(&address),
                credential_scope: credential_scope(&address),
                versioned_address: request.input.options.versioned_address,
            };
            let folded = MetadataCacheKey {
                case_folded: true,
                address: folded_key_address(&address),
                ..exact.clone()
            };
            [exact, folded]
        });
        // Carry the matching row's fields into the refetch under the same versioned_address.
        let mut inherited = CostFlags::default();
        let mut selected_root: Option<Option<RootInfo>> = None;
        let mut row_rejected = false;
        if let Some(keys) = &cache_keys {
            let mut miss = MetadataLookup::Miss;
            for key in keys {
                let (lookup, producing_root) = self.cache.probe_with_producing_root(key, requested);
                if (key.case_folded || producing_root.is_some())
                    && !matches!(lookup, MetadataLookup::Miss)
                {
                    if selected_root.is_none() {
                        selected_root = Some(
                            self.inner
                                .root_info_for(&address, &request.extensions, cancel.clone())
                                .await
                                .ok(),
                        );
                    }
                    if !selected_root
                        .as_ref()
                        .and_then(Option::as_ref)
                        .is_some_and(|root| {
                            Self::matches_producing_root(
                                root,
                                producing_root.as_ref(),
                                key.case_folded,
                            )
                        })
                    {
                        // An exact listing row can precede a valid folded
                        // Stat row for the nested root. Probe that key too.
                        row_rejected = true;
                        continue;
                    }
                }
                if matches!(lookup, MetadataLookup::Hit(MetadataCachePayload::Stat(_))) {
                    MetadataCache::record_lookup(key, &lookup);
                }
                match lookup {
                    MetadataLookup::Hit(MetadataCachePayload::Stat(mut info)) => {
                        // A hit registers too: a directory read constantly but
                        // always served from cache would otherwise be the
                        // least-recently-used scope and lose the very watch keeping
                        // it hittable.
                        self.watch_state.note_cached(&address);
                        // Only the address is the caller's spelling; the pin is the
                        // row's own answer and stays.
                        info.address = address;
                        return Ok(info);
                    }
                    MetadataLookup::Narrower { stored } => {
                        inherited = inherited.union(stored);
                        miss = MetadataLookup::Narrower { stored };
                    }
                    MetadataLookup::Hit(_) | MetadataLookup::Miss => {}
                }
            }
            MetadataCache::record_lookup(&keys[0], &miss);
        }
        // List-backed fallback for eligible object-form stats that
        // missed the Stat cache (directory forms delegate inside the probe).
        // A rejected row delegates directly: a parent listing must not
        // turn a containment refusal into success or an authoritative miss.
        if cache_keys.is_some() && !row_rejected {
            // The watch touches below are gated on the listing being HELD —
            // cached, or freshly retained — the same [`FencedInsert::Stored`]
            // rule the direct-stat fill applies: a fenced or oversized page
            // answers this one stat but leaves the cache holding nothing, so
            // registering its directory would spend one of the bounded
            // candidate scopes on a watch protecting nothing.
            let (answer, listing_held) = self
                .stat_from_parent_list(&request, requested, cancel.clone())
                .await;
            match answer {
                ListBackedStat::Found(info) => {
                    if listing_held {
                        self.watch_state.note_cached(&address);
                    }
                    return Ok(*info);
                }
                ListBackedStat::NotFound => {
                    // A held parent listing is a live cache entry whose
                    // directory is in use — even though this stat is an
                    // error. Without this touch a hot negative lookup lets
                    // its own directory age out of the watch budget.
                    if listing_held {
                        self.watch_state.note_cached(&address);
                    }
                    return Err(Error::new(
                        ErrorCode::NotFound,
                        "object not found in cached parent listing",
                    ));
                }
                ListBackedStat::Unavailable => {}
            }
        }
        // Read before the backend stat is issued: an invalidation landing
        // while it is in flight — a caller's sweep, a mutation, a watch event
        // — must fence the fill below, or the answer the backend gave BEFORE
        // the change is re-stored and served until TTL. Read only when there
        // is a key to fill: the generation shares the cache's state lock,
        // which a page insert holds for a whole listing, and a non-cacheable
        // stat (the directory forms) neither reads nor writes the cache, so
        // it must not queue behind a large fill for a fence it never uses.
        // Pairing the generation with the key makes reading one without the
        // other unrepresentable.
        let mut required = requested;
        let fenced_key = if let Some([exact, folded]) = cache_keys {
            // Reuse discovery from a cached-row probe, including its failure.
            // Unknown ownership must not be cached as an exact root: an
            // alternate-case mutation would then miss the row's invalidation.
            let root = match selected_root {
                Some(selected) => selected,
                None => self
                    .inner
                    .root_info_for(&address, &request.extensions, cancel.clone())
                    .await
                    .ok(),
            };
            root.filter(root_supports_cached_metadata).map(|root| {
                // The inner layer may itself answer from a cached listing.
                // Ask it for every field this row will claim.
                required.fields |= root.capabilities.stat_fields;
                let unscoped_file = ovstorage_plugin::is_unscoped_file_root(&root);
                let producing_root =
                    (root.case_insensitive || unscoped_file).then(|| ProducingRoot {
                        root: Arc::new(root.root),
                        unscoped_file,
                    });
                (
                    if root.case_insensitive { folded } else { exact },
                    self.cache.generation(),
                    producing_root,
                )
            })
        } else {
            None
        };
        let mut request = request;
        let mut upstream = required.union(inherited);
        // Fields from a cached row can become unreadable between stats.
        // Keep the original request for a retry if the row adds any fields.
        let retry = (upstream != required).then(|| (request.clone(), cancel.clone()));
        upstream.widen_stat(&mut request.input.options);
        let info = match (self.inner.stat(request, cancel).await, retry) {
            (Err(error), Some((mut retry, cancel)))
                if matches!(
                    error.code(),
                    ErrorCode::PermissionDenied | ErrorCode::Unsupported
                ) =>
            {
                upstream = required;
                upstream.widen_stat(&mut retry.input.options);
                self.inner.stat(retry, cancel).await?
            }
            (result, _) => result?,
        };
        if let Some((key, observed_generation, producing_root)) = fenced_key {
            match self.cache.insert_if_current_with_producing_root(
                key,
                MetadataCachePayload::Stat(info.clone()),
                upstream,
                observed_generation,
                producing_root,
            ) {
                FencedInsert::Stored => self.watch_state.note_cached(&address),
                FencedInsert::Fenced => tracing::debug!(
                    target: "ovstorage.metadata_cache",
                    address = %redacted_key_address(ovstorage_layer::node_address(&address).as_str()),
                    "metadata cache stat fill dropped: invalidated while the backend stat was in flight"
                ),
                FencedInsert::Oversized => {}
            }
        }
        Ok(info)
    }

    /// Stream the listing through, filling the `List` row and per-file `Stat`
    /// rows only once the stream ends naturally.
    ///
    /// Entries are forwarded as the consumer pulls them; the wrapper adds no
    /// prefetch. Because list-backed stat treats a cached listing as an
    /// authoritative view of its directory, a stream that is dropped after any
    /// entry or that fails mid-way stores nothing. Entries are retained for the
    /// fill only up to the cache budget, so a directory the cache could not
    /// hold anyway costs no memory beyond the entries in flight.
    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        // Forward-looking guard: a credentialed listing could carry privileged
        // ObjectInfo entries and seed per-file Stat entries. The broker does
        // not stamp list today, but keep both forms out of the cache for any
        // host that does so in the future.
        if request
            .extensions
            .get(ext::RESOLVED_OAUTH_CREDENTIAL)
            .is_some()
            || !crate::routing::list_is_cacheable(&request.input.prefix, &request.input.options)
        {
            return self.inner.list_stream(request, cancel).await;
        }
        let prefix = request.input.prefix.clone();
        let options = request.input.options.clone();
        let principal = Self::principal_of(&request.extensions);
        let root = match self
            .inner
            .root_info_for(&prefix, &request.extensions, cancel.clone())
            .await
        {
            Ok(root) if root_supports_cached_metadata(&root) => root,
            // Data access can still succeed while discovery is unavailable or
            // the mount's case rule is unknown, without caching under a guessed
            // invalidation rule.
            Ok(_) | Err(_) => return self.inner.list_stream(request, cancel).await,
        };
        // Read before the backend listing is issued: the completion fill runs
        // whenever the consumer finishes draining, which can be after an
        // invalidation of this very prefix — the fence keeps that fill from
        // re-storing the pre-invalidation snapshot.
        let observed_generation = self.cache.generation();
        let stream = self.inner.list_stream(request, cancel).await?;
        let cache = Arc::clone(&self.cache);
        let registrar = self.watch_state.registrar();
        Ok(Box::pin(crate::listing::CompletionListStream::new(
            stream,
            self.cache.max_entries(),
            move |items| {
                store_list(
                    &cache,
                    &registrar,
                    &prefix,
                    &options,
                    &items,
                    principal.as_deref(),
                    observed_generation,
                    &root,
                );
            },
        )))
    }

    // --- mutations: invalidate on success, error, or future drop -------------

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let _guard = InvalidationGuard::arm(&self.cache, vec![request.input.address.clone()]);
        self.inner.write(request, cancel).await
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let _guard = InvalidationGuard::arm(&self.cache, vec![request.input.address.clone()]);
        self.inner.write_stream(request, cancel).await
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let _guard = InvalidationGuard::arm(&self.cache, vec![request.input.address.clone()]);
        self.inner.delete(request, cancel).await
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let destination = request.input.destination.clone();
        // A directory copy lands children too. invalidate_prefix covers the
        // node under either slash spelling and descendants, excluding textual
        // siblings. The sweep also applies when an object coexists with keys
        // beneath its prefix.
        let _guard = InvalidationGuard::arm(&self.cache, vec![destination.clone()])
            .with_subtree(destination);
        self.inner.copy(request, cancel).await
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let source = request.input.source.clone();
        let destination = request.input.destination.clone();
        // A directory rename moves children too. invalidate_prefix covers the
        // node under either slash spelling and descendants, excluding textual
        // siblings. The sweeps also apply when an object coexists with keys
        // beneath its prefix.
        let _guard = InvalidationGuard::arm(&self.cache, vec![source.clone(), destination.clone()])
            .with_subtree(source)
            .with_subtree(destination);
        self.inner.rename(request, cancel).await
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let _guard = InvalidationGuard::arm(&self.cache, vec![request.input.address.clone()]);
        self.inner.update_metadata(request, cancel).await
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let _guard = InvalidationGuard::arm(&self.cache, vec![request.input.address.clone()]);
        self.inner.create_directory(request, cancel).await
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let address = request.input.address.clone();
        let _guard =
            InvalidationGuard::arm(&self.cache, vec![address.clone()]).with_subtree(address);
        self.inner.delete_directory(request, cancel).await
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let address = request.input.address.clone();
        // Continuations of both writes and copies sweep their address subtree.
        // This also clears directory-copy metadata refilled between redirect rounds.
        let mut guard =
            InvalidationGuard::arm(&self.cache, vec![address.clone()]).with_subtree(address);
        let result = self.inner.continue_write(request, cancel).await;
        // A redirect batch is mid-flight: the object remains unchanged.
        if matches!(&result, Ok(WriteStep::Redirects(_))) {
            guard.disarm_unchanged();
        }
        result
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        let watched_prefix = request.input.prefix.clone();
        let teardown = cancel.clone();
        let caller_watch = request
            .extensions
            .get(MANAGED_NOTIFICATION_DRAIN_EXTENSION)
            .is_none();
        let stream = self.inner.watch_directory(request, cancel).await?;
        if caller_watch {
            // The plugin ABI omits Opened and the host synthesizes it after
            // this call returns. Sweep here so the generation fence also
            // rejects fills already in flight. Managed drains sweep on open
            // in their own loop.
            self.clear_subtree(&watched_prefix);
        }

        // On Tokio a push watch awaits cache invalidation on the blocking pool
        // before delivering each frame. Pull watches and watches opened
        // outside Tokio invalidate inline as the caller advances the iterator.
        //
        // - `Created`/`Modified`/`MetadataChanged` drop the address's entries
        //   plus any parent listings containing it.
        // - `Deleted` additionally drops everything UNDER the address: a
        //   deleted directory takes its children's cached entries with it
        //   (for a file address the prefix sweep matches nothing extra).
        // - `Lapsed` means events were lost — anything cached under the
        //   watched prefix may be stale, so the whole watched subtree (and
        //   the listings containing it) is dropped.
        //
        // A stream error is an out-of-band coverage gap:
        // `GapSweepStream` runs `on_gap` — the same subtree sweep — and the
        // terminal signal flows up through any wrapper above so its cache
        // sweeps too. An ordinary caller stream also sweeps on a clean end.
        // The cache-owned managed drain does not: its loop reconnects finite
        // clean batches with bounded backoff, avoiding a sweep on every batch.
        // Invalidation is address-wide across principals (the safe direction,
        // like the mutation overrides).
        let event_cache = Arc::clone(&self.cache);
        let event_prefix = watched_prefix.clone();
        let gap_cache = Arc::clone(&self.cache);
        let gap_prefix = watched_prefix;
        Ok(GapSweepStream::new(
            stream,
            teardown,
            caller_watch,
            move |event: &ChangeEvent| match event {
                ChangeEvent::Opened => {}
                ChangeEvent::Object { address, kind, .. } => {
                    event_cache.invalidate_address(address);
                    event_cache.invalidate_lists_containing(address);
                    if *kind == ChangeKind::Deleted {
                        event_cache.invalidate_prefix(address);
                    }
                }
                ChangeEvent::Lapsed { .. } => {
                    event_cache.invalidate_prefix(&event_prefix);
                    event_cache.invalidate_lists_containing(&event_prefix);
                }
            },
            move || {
                gap_cache.invalidate_prefix(&gap_prefix);
                gap_cache.invalidate_lists_containing(&gap_prefix);
            },
        )
        .into_change_stream())
    }
}

#[cfg(test)]
mod list_stream_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::StreamExt as _;

    use super::*;

    const STREAM_ITEMS: usize = 128;
    const CONSUMED_ITEMS: usize = 3;

    pub(super) fn exact_root(layer_kind: &str) -> RootInfo {
        RootInfo {
            services: Vec::new(),
            services_refreshed_at_unix_nanos: 0,
            root: Url::parse("test:///root/").unwrap(),
            reads_in_place: false,
            case_insensitive: false,
            display_name: None,
            layer_kind: layer_kind.to_string(),
            connection_id: None,
            owning_target: None,
            capabilities: Capabilities::empty(),
            range_read_strategy: Default::default(),
            source: RouteSource::Static {
                layer: ovstorage_layer::ConfigLayer::Programmatic,
            },
            visible: true,
            visibility: Default::default(),
            alias_state: None,
            icon: None,
            user_metadata: Default::default(),
        }
    }

    #[derive(Clone, Default)]
    struct FlowCounters {
        produced: Arc<AtomicUsize>,
        released: Arc<AtomicUsize>,
        peak_in_flight: Arc<AtomicUsize>,
    }

    struct PullListingLayer {
        counters: FlowCounters,
    }

    #[async_trait]
    impl Layer for PullListingLayer {
        fn name(&self) -> &str {
            "pull-listing"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("pull-listing", LayerType::Backend, false)
        }

        fn root_info_for_cached(&self, url: &Url, _cx: &Extensions) -> Option<Result<RootInfo>> {
            (url.scheme() == "test").then(|| Ok(exact_root(self.name())))
        }

        async fn root_info_for(
            &self,
            _url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            Ok(exact_root(self.name()))
        }

        async fn list_stream(
            &self,
            _request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            let counters = self.counters.clone();
            Ok(Box::pin(futures::stream::unfold(0usize, move |index| {
                let counters = counters.clone();
                async move {
                    if index == STREAM_ITEMS {
                        return None;
                    }
                    let produced = counters.produced.fetch_add(1, Ordering::SeqCst) + 1;
                    let in_flight =
                        produced.saturating_sub(counters.released.load(Ordering::SeqCst));
                    counters
                        .peak_in_flight
                        .fetch_max(in_flight, Ordering::SeqCst);
                    Some((Ok(item(index)), index + 1))
                }
            })))
        }
    }

    /// A complete entry: a bare one (no etag, size or mtime) never answers
    /// a stat, see [`lists_stat_facts`].
    fn item(index: usize) -> ObjectInfo {
        ObjectInfo::from((
            Url::parse(&format!("test:///root/item-{index}")).unwrap(),
            BackendItemInfo {
                kind: ObjectKind::File,
                size: Some(0),
                ..BackendItemInfo::default()
            },
        ))
    }

    fn request() -> Request<ListRequest> {
        Request::new(ListRequest {
            prefix: Url::parse("test:///root/").unwrap(),
            options: ListOptions::default(),
        })
    }

    #[tokio::test]
    async fn forwards_sync_root_info_and_inner_decline() {
        let wrapper = MetadataCacheWrapperFactory::default()
            .create_wrapper(
                "metadata-cache",
                &LayerConfig::new(),
                Arc::new(PullListingLayer {
                    counters: FlowCounters::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let cx = Extensions::new();
        let address = Url::parse("test:///root/item").unwrap();
        let root = wrapper
            .root_info_for_cached(&address, &cx)
            .unwrap()
            .unwrap();
        assert_eq!(root, exact_root("pull-listing"));

        let unknown = Url::parse("other:///item").unwrap();
        assert!(wrapper.root_info_for_cached(&unknown, &cx).is_none());
    }

    #[tokio::test]
    async fn streaming_invariant_passes_entries_without_caching_partial_state() {
        let counters = FlowCounters::default();
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let wrapper = MetadataCacheWrapperFactory::with_cache(Arc::clone(&cache))
            .create_wrapper(
                "metadata-cache",
                &LayerConfig::new(),
                Arc::new(PullListingLayer {
                    counters: counters.clone(),
                }),
                None,
            )
            .await
            .unwrap();

        let mut stream = wrapper.list_stream(request(), None).await.unwrap();
        assert_eq!(
            counters.produced.load(Ordering::SeqCst),
            0,
            "opening the wrapper must not prefetch the inner stream"
        );

        for index in 0..CONSUMED_ITEMS {
            assert_eq!(stream.next().await.unwrap().unwrap(), item(index));
            assert_eq!(
                counters.produced.load(Ordering::SeqCst),
                index + 1,
                "one consumer pull must produce exactly one inner entry"
            );
            counters.released.fetch_add(1, Ordering::SeqCst);
        }
        drop(stream);

        assert_eq!(
            counters.produced.load(Ordering::SeqCst),
            CONSUMED_ITEMS,
            "dropping a partial stream must stop inner production"
        );
        assert!(
            counters.peak_in_flight.load(Ordering::SeqCst) <= 1,
            "the wrapper accumulated more than one entry"
        );

        let prefix = Url::parse("test:///root/").unwrap();
        let list_key = MetadataCacheKey {
            case_folded: false,
            kind: MetadataKind::List,
            principal_id: None,
            address: ovstorage_layer::node_spellings(&prefix).1,
            credential_scope: credential_scope(&prefix),
            versioned_address: false,
        };
        assert!(
            cache.get(&list_key, CostFlags::default()).hit().is_none(),
            "a partial stream must not seed an authoritative List row"
        );
        for index in 0..CONSUMED_ITEMS {
            let address = item(index).address;
            let stat_key = MetadataCacheKey {
                case_folded: false,
                kind: MetadataKind::Stat,
                principal_id: None,
                address: ovstorage_layer::node_address(&address),
                credential_scope: credential_scope(&prefix),
                versioned_address: false,
            };
            assert!(
                cache.get(&stat_key, CostFlags::default()).hit().is_none(),
                "a streamed entry must not seed list-backed Stat state"
            );
        }
    }

    /// The caller-visible sweep must also fence the fill a stream already in
    /// flight will make when it completes. The inner stream here snapshots the
    /// backend when it is OPENED; the sweep runs while the consumer is still
    /// draining; without the generation fence the completion callback would
    /// re-store the pre-sweep List row plus per-file Stat rows, and the next
    /// `stat`/`list` would serve them until TTL despite a sweep that reported
    /// success.
    #[tokio::test]
    async fn a_sweep_fences_the_fill_of_a_listing_already_in_flight() {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let wrapper = MetadataCacheWrapperFactory::with_cache(Arc::clone(&cache))
            .create_wrapper(
                "metadata-cache",
                &LayerConfig::new(),
                Arc::new(PullListingLayer {
                    counters: FlowCounters::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let prefix = Url::parse("test:///root/").unwrap();

        let mut stream = wrapper.list_stream(request(), None).await.unwrap();
        assert!(stream.next().await.is_some(), "the listing is in flight");
        wrapper.invalidate_cached_metadata_subtree(&prefix);
        while stream.next().await.is_some() {}
        drop(stream);

        let list_key = MetadataCacheKey {
            case_folded: false,
            kind: MetadataKind::List,
            principal_id: None,
            address: ovstorage_layer::node_spellings(&prefix).1,
            credential_scope: credential_scope(&prefix),
            versioned_address: false,
        };
        assert!(
            cache.get(&list_key, CostFlags::default()).hit().is_none(),
            "a completion fill must not resurrect the swept List row"
        );
        let address = item(0).address;
        let stat_key = MetadataCacheKey {
            case_folded: false,
            kind: MetadataKind::Stat,
            principal_id: None,
            address: ovstorage_layer::node_address(&address),
            credential_scope: credential_scope(&prefix),
            versioned_address: false,
        };
        assert!(
            cache.get(&stat_key, CostFlags::default()).hit().is_none(),
            "nor the per-file Stat rows the listing carries"
        );

        // The control: the very next listing, issued after the sweep, fills.
        let mut stream = wrapper.list_stream(request(), None).await.unwrap();
        while stream.next().await.is_some() {}
        drop(stream);
        assert!(
            cache.get(&list_key, CostFlags::default()).hit().is_some(),
            "the fence must cost one refetch, not the cache"
        );
    }

    /// The sibling fence on the direct-stat path: a sweep landing while the
    /// backend `stat` is in flight must drop the fill the answer would make.
    /// The inner layer here blocks inside `stat` until the test has swept;
    /// with a plain `insert` — or with `observed_generation` read after the
    /// await — the pre-sweep answer would be re-stored and served until TTL.
    #[tokio::test]
    async fn a_sweep_fences_the_fill_of_a_stat_already_in_flight() {
        struct GatedStatLayer {
            entered: Arc<tokio::sync::Semaphore>,
            release: Arc<tokio::sync::Semaphore>,
        }

        #[async_trait]
        impl Layer for GatedStatLayer {
            fn name(&self) -> &str {
                "gated-stat"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("gated-stat", LayerType::Backend, false)
            }

            async fn root_info_for(
                &self,
                _url: &Url,
                _cx: &Extensions,
                _cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                Ok(exact_root(self.name()))
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                self.entered.add_permits(1);
                // The guard returns its permit on drop, so once the test opens
                // the gate every later stat (the control below) passes through.
                let _release = self.release.acquire().await.expect("gate closed");
                Ok(ObjectInfo::from((
                    request.input.address,
                    BackendItemInfo {
                        kind: ObjectKind::File,
                        ..BackendItemInfo::default()
                    },
                )))
            }
        }

        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        let wrapper = MetadataCacheWrapperFactory::with_cache(Arc::clone(&cache))
            .create_wrapper(
                "metadata-cache",
                &LayerConfig::new(),
                Arc::new(GatedStatLayer {
                    entered: Arc::clone(&entered),
                    release: Arc::clone(&release),
                }),
                None,
            )
            .await
            .unwrap();

        let address = item(0).address;
        let in_flight = tokio::spawn({
            let wrapper = Arc::clone(&wrapper);
            let address = address.clone();
            async move {
                wrapper
                    .stat(
                        Request::new(StatRequest {
                            address,
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
            }
        });
        entered.acquire().await.unwrap().forget();
        wrapper.invalidate_cached_metadata_subtree(&Url::parse("test:///root/").unwrap());
        release.add_permits(1);
        in_flight.await.unwrap().unwrap();

        let stat_key = MetadataCacheKey {
            case_folded: false,
            kind: MetadataKind::Stat,
            principal_id: None,
            address: ovstorage_layer::node_address(&address),
            credential_scope: credential_scope(&address),
            versioned_address: false,
        };
        assert!(
            cache.get(&stat_key, CostFlags::default()).hit().is_none(),
            "a stat answered before the sweep must not re-store the swept row"
        );

        // The control: the very next stat, issued after the sweep, fills.
        wrapper
            .stat(
                Request::new(StatRequest {
                    address: address.clone(),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(
            cache.get(&stat_key, CostFlags::default()).hit().is_some(),
            "the fence must cost one refetch, not the cache"
        );
    }

    /// Stacked metadata caches (an outer stack's cache above a router whose
    /// child stack carries its own) must sweep bottom-up. Clearing the outer
    /// cache first opens a window where a stat misses the freshly cleared
    /// outer, answers from the still-stale inner, and refills the outer under
    /// a generation read AFTER the outer's clear — a fill the fence cannot
    /// drop, served until TTL. The layer between the two caches here holds
    /// the sweep while exactly such a stat runs; a stat issued after the
    /// sweep returns must reach the backend.
    #[tokio::test]
    async fn a_sweep_of_stacked_caches_clears_the_lower_cache_first() {
        struct CountingStatLayer {
            stats: Arc<AtomicUsize>,
        }

        #[async_trait]
        impl Layer for CountingStatLayer {
            fn name(&self) -> &str {
                "counting-stat"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("counting-stat", LayerType::Backend, false)
            }

            async fn root_info_for(
                &self,
                _url: &Url,
                _cx: &Extensions,
                _cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                Ok(exact_root(self.name()))
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                self.stats.fetch_add(1, Ordering::SeqCst);
                Ok(ObjectInfo::from((
                    request.input.address,
                    BackendItemInfo {
                        kind: ObjectKind::File,
                        ..BackendItemInfo::default()
                    },
                )))
            }
        }

        /// Stands between the two caches: requests pass straight through, but
        /// the sweep parks here until the test releases it, pinning the
        /// interleaving the ordering must survive.
        struct GatedSweepLayer {
            inner: LayerHandle,
            entered: std::sync::mpsc::Sender<()>,
            gate: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
        }

        #[async_trait]
        impl Layer for GatedSweepLayer {
            fn name(&self) -> &str {
                "gated-sweep"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("gated-sweep", LayerType::Wrapper, false)
            }

            fn inner_layer(&self) -> Option<&LayerHandle> {
                Some(&self.inner)
            }

            fn invalidate_cached_metadata_subtree(&self, prefix: &Url) {
                self.entered.send(()).expect("test dropped the receiver");
                self.gate
                    .lock()
                    .unwrap()
                    .recv()
                    .expect("test dropped the gate");
                self.inner.invalidate_cached_metadata_subtree(prefix);
            }
        }

        let stats = Arc::new(AtomicUsize::new(0));
        let inner_wrapper = MetadataCacheWrapperFactory::default()
            .create_wrapper(
                "inner-metadata-cache",
                &LayerConfig::new(),
                Arc::new(CountingStatLayer {
                    stats: Arc::clone(&stats),
                }),
                None,
            )
            .await
            .unwrap();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (gate_tx, gate_rx) = std::sync::mpsc::channel();
        let outer_wrapper = MetadataCacheWrapperFactory::default()
            .create_wrapper(
                "outer-metadata-cache",
                &LayerConfig::new(),
                Arc::new(GatedSweepLayer {
                    inner: inner_wrapper,
                    entered: entered_tx,
                    gate: std::sync::Mutex::new(gate_rx),
                }),
                None,
            )
            .await
            .unwrap();

        let address = item(0).address;
        let stat = |wrapper: Arc<dyn Layer>, address: Url| async move {
            wrapper
                .stat(
                    Request::new(StatRequest {
                        address,
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap()
        };
        // Seed both caches with the pre-sweep row.
        stat(
            Arc::clone(&outer_wrapper) as Arc<dyn Layer>,
            address.clone(),
        )
        .await;
        assert_eq!(
            stats.load(Ordering::SeqCst),
            1,
            "the seed reached the backend"
        );

        let sweep = tokio::task::spawn_blocking({
            let outer_wrapper = Arc::clone(&outer_wrapper);
            move || {
                outer_wrapper
                    .invalidate_cached_metadata_subtree(&Url::parse("test:///root/").unwrap())
            }
        });
        tokio::task::spawn_blocking(move || entered_rx.recv())
            .await
            .unwrap()
            .expect("the sweep reached the gate");
        // The racing stat, between whatever the sweep cleared before the gate
        // and whatever it clears after: with the outer cache cleared first,
        // this refilled it from the stale inner row.
        stat(
            Arc::clone(&outer_wrapper) as Arc<dyn Layer>,
            address.clone(),
        )
        .await;
        gate_tx.send(()).expect("the sweep dropped the gate");
        sweep.await.unwrap();

        stat(outer_wrapper as Arc<dyn Layer>, address).await;
        assert_eq!(
            stats.load(Ordering::SeqCst),
            2,
            "a stat after the sweep returned must reach the backend, not a resurrected row"
        );
    }

    /// The fence reaches only fills its invalidation covers: a sweep of an
    /// UNRELATED subtree while the listing is in flight must not drop the
    /// fill. Mutations and watch events run the same invalidation entry
    /// points, so with a cache-wide fence a host writing steadily in one
    /// directory starved every concurrent fill elsewhere and the cache
    /// stopped retaining rows at all.
    #[tokio::test]
    async fn an_unrelated_sweep_does_not_fence_a_listing_in_flight() {
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let wrapper = MetadataCacheWrapperFactory::with_cache(Arc::clone(&cache))
            .create_wrapper(
                "metadata-cache",
                &LayerConfig::new(),
                Arc::new(PullListingLayer {
                    counters: FlowCounters::default(),
                }),
                None,
            )
            .await
            .unwrap();

        let mut stream = wrapper.list_stream(request(), None).await.unwrap();
        assert!(stream.next().await.is_some(), "the listing is in flight");
        // The busy neighbour: a subtree sweep plus the invalidation pair a
        // mutation of one of its files runs.
        wrapper.invalidate_cached_metadata_subtree(&Url::parse("test:///busy/").unwrap());
        cache.invalidate_address(&Url::parse("test:///busy/file").unwrap());
        cache.invalidate_lists_containing(&Url::parse("test:///busy/file").unwrap());
        while stream.next().await.is_some() {}
        drop(stream);

        let prefix = Url::parse("test:///root/").unwrap();
        let list_key = MetadataCacheKey {
            case_folded: false,
            kind: MetadataKind::List,
            principal_id: None,
            address: ovstorage_layer::node_spellings(&prefix).1,
            credential_scope: credential_scope(&prefix),
            versioned_address: false,
        };
        assert!(
            cache.get(&list_key, CostFlags::default()).hit().is_some(),
            "an unrelated invalidation must not cost this listing its fill"
        );
    }

    /// The watch-bookkeeping gate on the list-backed stat path: a sweep
    /// landing while the parent listing is being fetched fences the page, so
    /// the cache holds nothing — and the answered stat must not register the
    /// directory as a candidate watch scope, exactly as the direct-stat arm
    /// registers only on [`FencedInsert::Stored`]. A scope registered for a
    /// page that stored nothing spends one of the bounded candidate slots on
    /// a watch protecting nothing. The inner layer opts into list-backed stat
    /// and parks inside `list_stream` until the test has swept.
    #[tokio::test]
    async fn a_fenced_list_backed_stat_does_not_register_watch_bookkeeping() {
        struct GatedListBackedLayer {
            entered: Arc<tokio::sync::Semaphore>,
            release: Arc<tokio::sync::Semaphore>,
        }

        #[async_trait]
        impl Layer for GatedListBackedLayer {
            fn name(&self) -> &str {
                "gated-list-backed"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("gated-list-backed", LayerType::Backend, false)
            }

            async fn root_info_for(
                &self,
                url: &Url,
                _cx: &Extensions,
                _cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                Ok(RootInfo {
                    services: Vec::new(),
                    services_refreshed_at_unix_nanos: 0,
                    reads_in_place: false,
                    case_insensitive: false,
                    root: url.clone(),
                    display_name: None,
                    layer_kind: "gated-list-backed".to_string(),
                    connection_id: None,
                    owning_target: None,
                    capabilities: Capabilities {
                        supports_list: true,
                        wants_list_backed_stat: true,
                        list_entry_fields: InfoFields::SIZE,
                        ..Capabilities::empty()
                    },
                    range_read_strategy: Default::default(),
                    source: RouteSource::Static {
                        layer: ovstorage_layer::ConfigLayer::Programmatic,
                    },
                    visible: true,
                    visibility: Default::default(),
                    alias_state: None,
                    icon: None,
                    user_metadata: Default::default(),
                })
            }

            async fn list_stream(
                &self,
                _request: Request<ListRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ListStream> {
                self.entered.add_permits(1);
                // The guard returns its permit on drop, so once the test opens
                // the gate every later listing (the control below) passes.
                let _release = self.release.acquire().await.expect("gate closed");
                Ok(Box::pin(futures::stream::iter([Ok(item(0))])))
            }
        }

        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let entered = Arc::new(tokio::sync::Semaphore::new(0));
        let release = Arc::new(tokio::sync::Semaphore::new(0));
        // Built directly rather than through the factory: the watch state must
        // be ENABLED for `note_cached` to record anything, without spawning
        // the factory's drain tasks the assertion does not need.
        let wrapper = Arc::new(MetadataCacheWrapper {
            name: "metadata-cache".to_string(),
            descriptor: descriptor(METADATA_CACHE_KIND, LayerType::Wrapper, false),
            watch_state: CacheWatchState::new(true),
            inner: Arc::new(GatedListBackedLayer {
                entered: Arc::clone(&entered),
                release: Arc::clone(&release),
            }),
            cache: Arc::clone(&cache),
        });

        let address = item(0).address;
        let scope = Url::parse("test:///root/").unwrap();
        let in_flight = tokio::spawn({
            let wrapper = Arc::clone(&wrapper);
            let address = address.clone();
            async move {
                wrapper
                    .stat(
                        Request::new(StatRequest {
                            address,
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
            }
        });
        entered.acquire().await.unwrap().forget();
        wrapper.invalidate_cached_metadata_subtree(&scope);
        release.add_permits(1);
        in_flight
            .await
            .unwrap()
            .expect("the fetched listing still answers the stat");
        assert!(
            !wrapper.watch_state.has_candidate_scope(&scope),
            "a fenced list fill must not spend a candidate scope on a directory the cache is not holding"
        );

        // The control: the very next stat refetches the listing after the
        // sweep, its page sticks, and the watch bookkeeping registers.
        wrapper
            .stat(
                Request::new(StatRequest {
                    address,
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(
            wrapper.watch_state.has_candidate_scope(&scope),
            "a retained list fill registers its directory"
        );
    }

    /// A stat of an address whose no-wait lookup names a root that serves it
    /// and not its parent never looks the parent up: the parent's listing
    /// could not answer for the object, and its lookup may wait on what the
    /// stat never would (a Router holds a lookup whose only route is an
    /// anonymous fallback while a connection settles). The inner layer never
    /// answers a held lookup of the parent.
    #[tokio::test]
    async fn a_stat_whose_root_does_not_cover_its_parent_does_not_look_the_parent_up() {
        const OWN_ROOT: &str = "test:///host/assets/";
        const PARENT: &str = "test:///host/";

        fn own_root() -> RootInfo {
            RootInfo {
                services: Vec::new(),
                services_refreshed_at_unix_nanos: 0,
                reads_in_place: false,
                case_insensitive: false,
                root: Url::parse(OWN_ROOT).unwrap(),
                display_name: None,
                layer_kind: "prefix-root".to_string(),
                connection_id: None,
                owning_target: None,
                capabilities: Capabilities {
                    supports_list: true,
                    wants_list_backed_stat: true,
                    list_entry_fields: InfoFields::SIZE,
                    ..Capabilities::empty()
                },
                range_read_strategy: Default::default(),
                source: RouteSource::Static {
                    layer: ovstorage_layer::ConfigLayer::Programmatic,
                },
                visible: true,
                visibility: Default::default(),
                alias_state: None,
                icon: None,
                user_metadata: Default::default(),
            }
        }

        struct PrefixRootLayer {
            stats: AtomicUsize,
            parent_lookups: AtomicUsize,
        }

        #[async_trait]
        impl Layer for PrefixRootLayer {
            fn name(&self) -> &str {
                "prefix-root"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("prefix-root", LayerType::Backend, false)
            }

            fn root_info_for_cached(
                &self,
                url: &Url,
                _cx: &Extensions,
            ) -> Option<Result<RootInfo>> {
                (url.as_str() != PARENT).then(|| Ok(own_root()))
            }

            async fn root_info_for(
                &self,
                url: &Url,
                _cx: &Extensions,
                _cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                if url.as_str() == PARENT {
                    self.parent_lookups.fetch_add(1, Ordering::SeqCst);
                    futures::future::pending::<()>().await;
                }
                Ok(own_root())
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                self.stats.fetch_add(1, Ordering::SeqCst);
                Ok(ObjectInfo::from((
                    request.input.address,
                    BackendItemInfo {
                        kind: ObjectKind::File,
                        size: Some(3),
                        ..BackendItemInfo::default()
                    },
                )))
            }
        }

        let inner = Arc::new(PrefixRootLayer {
            stats: AtomicUsize::new(0),
            parent_lookups: AtomicUsize::new(0),
        });
        let wrapper = MetadataCacheWrapper {
            name: "metadata-cache".to_string(),
            descriptor: descriptor(METADATA_CACHE_KIND, LayerType::Wrapper, false),
            watch_state: CacheWatchState::new(false),
            inner: inner.clone(),
            cache: Arc::new(MetadataCache::new(&MetadataCacheConfig::default())),
        };
        let address = Url::parse("test:///host/assets").unwrap();
        let own = inner
            .root_info_for(&address, &Extensions::new(), None)
            .await
            .unwrap();
        assert!(
            address::root_covers(&own, &address)
                && !address::root_covers(&own, &Url::parse(PARENT).unwrap()),
            "premise: the address's root serves it and not its parent"
        );

        let info = tokio::time::timeout(
            Duration::from_secs(5),
            wrapper.stat(
                Request::new(StatRequest {
                    address,
                    options: StatOptions::default(),
                }),
                None,
            ),
        )
        .await
        .expect("the stat waited on its parent's lookup")
        .unwrap();
        assert_eq!(info.size, Some(3));
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
        assert_eq!(inner.parent_lookups.load(Ordering::SeqCst), 0);
    }
}

#[cfg(test)]
mod caller_watch_tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::TryStreamExt as _;
    use tokio::sync::Semaphore;

    use super::*;

    const ROOT: &str = "test:///root/";
    const DIR: &str = "test:///root/d/";
    const OBJ: &str = "test:///root/d/obj";
    const NEW: &str = "test:///root/d/new";

    struct WatchedBackend {
        objects: Mutex<HashMap<Url, u64>>,
        next_watch: Mutex<Option<ChangeStream>>,
        stats: AtomicUsize,
        watch_opens: AtomicUsize,
        stat_gate: Semaphore,
        watch_gate: Semaphore,
    }

    fn file(address: Url, size: u64) -> ObjectInfo {
        ObjectInfo::from((
            address,
            BackendItemInfo {
                kind: ObjectKind::File,
                size: Some(size),
                ..BackendItemInfo::default()
            },
        ))
    }

    #[async_trait]
    impl Layer for WatchedBackend {
        fn name(&self) -> &str {
            "watched"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor(self.name(), LayerType::Backend, false)
        }

        async fn root_info_for(
            &self,
            _url: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            Ok(list_stream_tests::exact_root(self.name()))
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            self.stats.fetch_add(1, Ordering::SeqCst);
            let address = request.input.address;
            let size = self.objects.lock().unwrap().get(&address).copied();
            let _permit = self.stat_gate.acquire().await.unwrap();
            size.map(|size| file(address, size))
                .ok_or_else(|| Error::new(ErrorCode::NotFound, "missing object"))
        }

        async fn list_stream(
            &self,
            request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            let entries: Vec<_> = self
                .objects
                .lock()
                .unwrap()
                .iter()
                .filter(|(url, _)| {
                    address::parent_and_name(url).is_some_and(|(p, _)| p == request.input.prefix)
                })
                .map(|(url, size)| Ok(file(url.clone(), *size)))
                .collect();
            Ok(Box::pin(futures::stream::iter(entries)))
        }

        async fn watch_directory(
            &self,
            _request: Request<WatchDirectoryRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ChangeStream> {
            self.watch_opens.fetch_add(1, Ordering::SeqCst);
            let _permit = self.watch_gate.acquire().await.unwrap();
            Ok(self
                .next_watch
                .lock()
                .unwrap()
                .take()
                .unwrap_or_else(|| ChangeStream::from_stream(futures::stream::pending())))
        }
    }

    async fn setup() -> (LayerHandle, Arc<WatchedBackend>, Arc<MetadataCache>) {
        let backend = Arc::new(WatchedBackend {
            objects: Mutex::new(HashMap::from([(Url::parse(OBJ).unwrap(), 1)])),
            next_watch: Mutex::default(),
            stats: AtomicUsize::new(0),
            watch_opens: AtomicUsize::new(0),
            stat_gate: Semaphore::new(1),
            watch_gate: Semaphore::new(1),
        });
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let wrapper = MetadataCacheWrapperFactory::with_cache(cache.clone())
            .create_wrapper("metadata-cache", &LayerConfig::new(), backend.clone(), None)
            .await
            .unwrap();
        (wrapper, backend, cache)
    }

    fn stat(address: &str) -> Request<StatRequest> {
        Request::new(StatRequest {
            address: Url::parse(address).unwrap(),
            options: StatOptions::default(),
        })
    }

    fn watch(prefix: &str) -> Request<WatchDirectoryRequest> {
        Request::new(WatchDirectoryRequest {
            prefix: Url::parse(prefix).unwrap(),
            options: WatchDirectoryOptions::default(),
        })
    }

    async fn fill_listing(wrapper: &LayerHandle, prefix: &str, expected: &[ObjectInfo]) {
        let request = Request::new(ListRequest {
            prefix: Url::parse(prefix).unwrap(),
            options: ListOptions::default(),
        });
        let entries: Vec<_> = wrapper
            .list_stream(request, None)
            .await
            .unwrap()
            .try_collect()
            .await
            .unwrap();
        assert_eq!(entries, expected);
    }

    fn cached(cache: &MetadataCache, kind: MetadataKind, address: &str) -> bool {
        let url = Url::parse(address).unwrap();
        let key = MetadataCacheKey {
            address: ovstorage_layer::node_address(&url),
            kind,
            case_folded: false,
            principal_id: None,
            credential_scope: credential_scope(&url),
            versioned_address: false,
        };
        cache.get(&key, CostFlags::default()).hit().is_some()
    }

    #[test]
    fn pull_and_push_watches_deliver_events_without_a_tokio_runtime() {
        let (wrapper, backend, _) = futures::executor::block_on(setup());
        let lapsed = ChangeEvent::Lapsed { since: None };
        for inner in [
            ChangeStream::from_iter(std::iter::once(Ok(lapsed.clone()))),
            ChangeStream::from_stream(futures::stream::iter([Ok(lapsed.clone())])),
        ] {
            *backend.next_watch.lock().unwrap() = Some(inner);
            let mut events = futures::executor::block_on(wrapper.watch_directory(watch(DIR), None))
                .expect("open watch outside Tokio");
            assert!(!events.is_push());
            assert_eq!(events.next(), Some(Ok(lapsed.clone())));
        }
    }

    #[tokio::test]
    async fn a_push_watch_invalidates_stat_before_delivering_the_change() {
        let (wrapper, backend, cache) = setup().await;
        let modified = ChangeEvent::Object {
            address: Url::parse(OBJ).unwrap(),
            kind: ChangeKind::Modified,
            etag: None,
            version: None,
            size: None,
            mtime: None,
            at: std::time::UNIX_EPOCH,
        };
        *backend.next_watch.lock().unwrap() = Some(ChangeStream::from_stream(
            futures::stream::iter([Ok(modified.clone())]),
        ));
        let watch = wrapper.watch_directory(watch(DIR), None).await.unwrap();
        assert!(watch.is_push());

        wrapper.stat(stat(OBJ), None).await.unwrap();
        assert!(cached(&cache, MetadataKind::Stat, OBJ));
        assert_eq!(
            watch.into_stream().try_next().await.unwrap(),
            Some(modified)
        );
        assert!(!cached(&cache, MetadataKind::Stat, OBJ));
    }

    #[tokio::test]
    async fn opening_a_caller_watch_invalidates_the_rows_it_covers() {
        let (wrapper, backend, cache) = setup().await;
        assert_eq!(wrapper.stat(stat(OBJ), None).await.unwrap().size, Some(1));
        assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
        fill_listing(&wrapper, ROOT, &[]).await;
        fill_listing(&wrapper, DIR, &[file(Url::parse(OBJ).unwrap(), 1)]).await;
        assert_eq!(wrapper.stat(stat(OBJ), None).await.unwrap().size, Some(1));
        assert_eq!(
            wrapper.stat(stat(NEW), None).await.unwrap_err().code(),
            ErrorCode::NotFound
        );
        assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

        {
            let mut objects = backend.objects.lock().unwrap();
            objects.insert(Url::parse(OBJ).unwrap(), 2);
            objects.insert(Url::parse(NEW).unwrap(), 3);
        }
        assert!(cached(&cache, MetadataKind::List, ROOT));
        let _watch = wrapper.watch_directory(watch(DIR), None).await.unwrap();
        assert!(!cached(&cache, MetadataKind::List, ROOT));
        assert_eq!(backend.watch_opens.load(Ordering::SeqCst), 1);
        assert_eq!(wrapper.stat(stat(OBJ), None).await.unwrap().size, Some(2));
        assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
        assert_eq!(wrapper.stat(stat(NEW), None).await.unwrap().size, Some(3));
        assert_eq!(backend.stats.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn caller_watch_open_sweeps_a_stat_filled_during_the_handshake() {
        let (wrapper, backend, cache) = setup().await;
        let gate = backend.watch_gate.acquire().await.unwrap();
        let mut opening = wrapper.watch_directory(watch(DIR), None);
        assert!(futures::poll!(&mut opening).is_pending());
        assert_eq!(backend.watch_opens.load(Ordering::SeqCst), 1);

        assert_eq!(wrapper.stat(stat(OBJ), None).await.unwrap().size, Some(1));
        assert!(cached(&cache, MetadataKind::Stat, OBJ));
        backend
            .objects
            .lock()
            .unwrap()
            .insert(Url::parse(OBJ).unwrap(), 2);

        drop(gate);
        let _watch = opening.await.unwrap();
        assert_eq!(wrapper.stat(stat(OBJ), None).await.unwrap().size, Some(2));
        assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn a_stat_in_flight_across_a_caller_watch_open_is_not_stored() {
        let (wrapper, backend, cache) = setup().await;
        let gate = backend.stat_gate.acquire().await.unwrap();
        let mut in_flight = wrapper.stat(stat(OBJ), None);
        assert!(futures::poll!(&mut in_flight).is_pending());
        assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

        backend
            .objects
            .lock()
            .unwrap()
            .insert(Url::parse(OBJ).unwrap(), 2);
        let _watch = wrapper.watch_directory(watch(ROOT), None).await.unwrap();
        drop(gate);
        assert_eq!(in_flight.await.unwrap().size, Some(1));
        assert!(!cached(&cache, MetadataKind::Stat, OBJ));

        assert_eq!(wrapper.stat(stat(OBJ), None).await.unwrap().size, Some(2));
        assert!(cached(&cache, MetadataKind::Stat, OBJ));
    }

    #[tokio::test]
    async fn a_managed_drain_watch_open_does_not_sweep() {
        let (wrapper, backend, cache) = setup().await;
        fill_listing(&wrapper, DIR, &[file(Url::parse(OBJ).unwrap(), 1)]).await;
        assert!(cached(&cache, MetadataKind::Stat, OBJ));
        assert!(cached(&cache, MetadataKind::List, DIR));

        let mut request = watch(DIR);
        request
            .extensions
            .insert(MANAGED_NOTIFICATION_DRAIN_EXTENSION, Vec::new());
        let _watch = wrapper.watch_directory(request, None).await.unwrap();
        assert_eq!(backend.watch_opens.load(Ordering::SeqCst), 1);
        assert!(cached(&cache, MetadataKind::Stat, OBJ));
        assert!(cached(&cache, MetadataKind::List, DIR));
    }
}

#[cfg(test)]
mod case_insensitive_tests {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use futures::StreamExt as _;

    use super::*;

    /// A local recorder keeps parallel tests' cache traffic out of these
    /// assertions. The current-thread runtime below keeps every probe on the
    /// thread where the recorder is installed.
    #[derive(Default)]
    struct ProbeRecorder {
        counts: [Arc<metrics::atomics::AtomicU64>; 4],
    }

    impl ProbeRecorder {
        /// Stat hits, Stat misses, List hits, List misses since the last call.
        fn take(&self) -> [u64; 4] {
            self.counts
                .each_ref()
                .map(|count| count.swap(0, Ordering::SeqCst))
        }
    }

    impl metrics::Recorder for ProbeRecorder {
        fn describe_counter(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }

        fn describe_gauge(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }

        fn describe_histogram(
            &self,
            _: metrics::KeyName,
            _: Option<metrics::Unit>,
            _: metrics::SharedString,
        ) {
        }

        fn register_counter(
            &self,
            key: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Counter {
            let kind = key
                .labels()
                .find(|label| label.key() == "kind")
                .map(metrics::Label::value);
            let index = match (key.name(), kind) {
                ("ovstorage_metadata_cache_hits_total", Some("stat")) => 0,
                ("ovstorage_metadata_cache_misses_total", Some("stat")) => 1,
                ("ovstorage_metadata_cache_hits_total", Some("list")) => 2,
                ("ovstorage_metadata_cache_misses_total", Some("list")) => 3,
                _ => return metrics::Counter::noop(),
            };
            metrics::Counter::from_arc(self.counts[index].clone())
        }

        fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
            metrics::Gauge::noop()
        }

        fn register_histogram(
            &self,
            _: &metrics::Key,
            _: &metrics::Metadata<'_>,
        ) -> metrics::Histogram {
            metrics::Histogram::noop()
        }
    }

    struct CaseLayer {
        case_insensitive: bool,
        list_backed: bool,
        fail_discovery: AtomicBool,
        roots: AtomicUsize,
        stats: AtomicUsize,
        lists: AtomicUsize,
        stat_options: Mutex<Vec<StatOptions>>,
        /// What every `list_stream` answers: one complete `test:///Root/x`
        /// unless a test replaces it.
        listing: Mutex<Vec<ObjectInfo>>,
    }

    fn url(value: &str) -> Url {
        address::parse(value).unwrap()
    }

    /// A complete entry: a bare one (no etag, size or mtime) never answers
    /// a stat, see [`lists_stat_facts`].
    fn object(address: Url) -> ObjectInfo {
        ObjectInfo::from((
            address,
            BackendItemInfo {
                kind: ObjectKind::File,
                size: Some(0),
                ..BackendItemInfo::default()
            },
        ))
    }

    #[async_trait]
    impl Layer for CaseLayer {
        fn name(&self) -> &str {
            "case-layer"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("case-layer", LayerType::Backend, false)
        }

        async fn root_info_for(
            &self,
            _address: &Url,
            _cx: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<RootInfo> {
            self.roots.fetch_add(1, Ordering::SeqCst);
            if self.fail_discovery.load(Ordering::SeqCst) {
                return Err(Error::new(
                    ErrorCode::Transient,
                    "root discovery unavailable",
                ));
            }
            Ok(RootInfo {
                services: Vec::new(),
                services_refreshed_at_unix_nanos: 0,
                root: url("test:///Root/"),
                reads_in_place: false,
                case_insensitive: self.case_insensitive,
                display_name: None,
                layer_kind: "case-layer".to_string(),
                connection_id: None,
                owning_target: None,
                capabilities: Capabilities {
                    supports_list: true,
                    wants_list_backed_stat: self.list_backed,
                    list_entry_fields: InfoFields::SIZE,
                    stat_fields: InfoFields::VERSION | InfoFields::CHECKSUMS,
                    ..Capabilities::empty()
                },
                range_read_strategy: Default::default(),
                source: RouteSource::Static {
                    layer: ovstorage_layer::ConfigLayer::Programmatic,
                },
                visible: true,
                visibility: Default::default(),
                alias_state: None,
                icon: None,
                user_metadata: Default::default(),
            })
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            self.stats.fetch_add(1, Ordering::SeqCst);
            self.stat_options
                .lock()
                .unwrap()
                .push(request.input.options);
            let mut info = object(request.input.address);
            info.version = Some("v1".into());
            info.checksums
                .insert(ChecksumAlgorithm::crc32c(), vec![0; 4]);
            Ok(info)
        }

        async fn list_stream(
            &self,
            _request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            self.lists.fetch_add(1, Ordering::SeqCst);
            let listing = self.listing.lock().unwrap().clone();
            Ok(Box::pin(futures::stream::iter(listing.into_iter().map(Ok))))
        }

        async fn write(
            &self,
            request: Request<WriteRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteResult> {
            Ok(WriteResult {
                info: object(request.input.address),
            })
        }
    }

    fn wrapper(
        case_insensitive: bool,
        list_backed: bool,
    ) -> (MetadataCacheWrapper, Arc<CaseLayer>) {
        let inner = Arc::new(CaseLayer {
            case_insensitive,
            list_backed,
            fail_discovery: AtomicBool::new(false),
            roots: AtomicUsize::new(0),
            stats: AtomicUsize::new(0),
            lists: AtomicUsize::new(0),
            stat_options: Mutex::new(Vec::new()),
            listing: Mutex::new(vec![object(url("test:///Root/x"))]),
        });
        let wrapper = MetadataCacheWrapper {
            name: "metadata-cache".to_string(),
            descriptor: descriptor(METADATA_CACHE_KIND, LayerType::Wrapper, false),
            watch_state: CacheWatchState::new(false),
            inner: inner.clone(),
            cache: Arc::new(MetadataCache::new(&MetadataCacheConfig::default())),
        };
        (wrapper, inner)
    }

    async fn stat(wrapper: &MetadataCacheWrapper, address: &str) -> ObjectInfo {
        stat_with_fields(wrapper, address, InfoFields::empty()).await
    }

    async fn stat_with_fields(
        wrapper: &MetadataCacheWrapper,
        address: &str,
        fields: InfoFields,
    ) -> ObjectInfo {
        let info = wrapper
            .stat(
                Request::new(StatRequest {
                    address: url(address),
                    options: StatOptions {
                        fields,
                        ..StatOptions::default()
                    },
                }),
                None,
            )
            .await
            .unwrap();
        assert_eq!(info.address, url(address), "keep the caller's spelling");
        info
    }

    async fn write_other_case(wrapper: &MetadataCacheWrapper) {
        wrapper
            .write(
                Request::new(WriteRequest {
                    address: url("test:///ROOT/x"),
                    body: Body::Bytes(Vec::new()),
                    options: WriteOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn direct_stat_row_covers_declared_and_requested_fields() {
        let (wrapper, inner) = wrapper(false, false);
        let address = "test:///Root/x";
        for fields in [InfoFields::SIZE, InfoFields::CHECKSUMS] {
            let info = stat_with_fields(&wrapper, address, fields).await;
            assert_eq!(info.size, Some(0));
            assert_eq!(
                info.checksums.get(&ChecksumAlgorithm::crc32c()),
                Some([0; 4].as_slice())
            );
        }
        let cached = stat_with_fields(&wrapper, address, InfoFields::VERSION).await;
        assert_eq!(cached.version.as_deref(), Some("v1"));
        stat_with_fields(&wrapper, address, InfoFields::SIZE | InfoFields::VERSION).await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
        assert_eq!(inner.lists.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn fresh_stat_bypasses_and_invalidates_the_cached_row() {
        let (wrapper, inner) = wrapper(false, false);
        let address = "test:///Root/x";
        stat(&wrapper, address).await;
        stat(&wrapper, address).await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

        let mut request = Request::new(StatRequest {
            address: url(address),
            options: StatOptions::default(),
        });
        request.extensions.insert(ext::FRESH_STAT, Vec::new());
        wrapper.stat(request, None).await.unwrap();
        assert_eq!(inner.stats.load(Ordering::SeqCst), 2);

        stat(&wrapper, address).await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn metadata_probe_metrics_count_cold_and_warm_stats_once_for_both_case_rules() {
        let recorder = ProbeRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                for fold in [false, true] {
                    let (wrapper, inner) = wrapper(fold, false);
                    stat(&wrapper, "test:///Root/x").await;
                    assert_eq!(recorder.take(), [0, 1, 0, 1], "one miss per probe");

                    let request = if fold {
                        "test:///root/x"
                    } else {
                        "test:///Root/x"
                    };
                    stat(&wrapper, request).await;
                    assert_eq!(recorder.take(), [1, 0, 0, 0], "a warm hit has no misses");
                    assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

                    stat_with_fields(&wrapper, request, InfoFields::all()).await;
                    assert_eq!(recorder.take(), [0, 1, 0, 1], "narrower is one miss");
                    assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
                }
            });
        });
    }

    #[test]
    fn metadata_probe_metrics_count_list_backed_hits_once_for_both_case_rules() {
        let recorder = ProbeRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                for fold in [false, true] {
                    let (wrapper, inner) = wrapper(fold, true);
                    stat_with_fields(&wrapper, "test:///Root/x", InfoFields::SIZE).await;
                    assert_eq!(recorder.take(), [0, 1, 0, 1]);
                    wrapper.cache.invalidate_address(&url("test:///Root/x"));

                    let request = if fold {
                        "test:///root/x"
                    } else {
                        "test:///Root/x"
                    };
                    stat_with_fields(&wrapper, request, InfoFields::SIZE).await;
                    assert_eq!(recorder.take(), [0, 1, 1, 0], "the List probe hits once");

                    let absent = if fold {
                        "test:///root/missing"
                    } else {
                        "test:///Root/missing"
                    };
                    let error = wrapper
                        .stat(
                            Request::new(StatRequest {
                                address: url(absent),
                                options: StatOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .unwrap_err();
                    assert_eq!(error.code(), ErrorCode::NotFound);
                    assert_eq!(recorder.take(), [0, 1, 1, 0], "an authoritative page hits");
                    assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
                    assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
                }
            });
        });
    }

    #[test]
    fn rejected_exact_list_page_still_probes_the_folded_page() {
        let recorder = ProbeRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                for has_folded_page in [false, true] {
                    let (wrapper, inner) = wrapper(true, true);
                    for folded in [false, true] {
                        if folded && !has_folded_page {
                            continue;
                        }
                        let mut item = object(url("test:///Root/x"));
                        item.size = Some(if folded { 42 } else { 7 });
                        let key = MetadataCacheKey {
                            kind: MetadataKind::List,
                            principal_id: None,
                            case_folded: folded,
                            address: if folded {
                                folded_list_key_address(&url("test:///Root/"))
                            } else {
                                "test:///Root/".into()
                            },
                            credential_scope: None,
                            versioned_address: false,
                        };
                        wrapper.cache.insert_if_current_with_root(
                            key,
                            MetadataCachePayload::List(vec![item]),
                            CostFlags::default(),
                            wrapper.cache.generation(),
                            Some(Arc::new(url(if folded {
                                "test:///Root/"
                            } else {
                                "test:///"
                            }))),
                        );
                    }
                    let info = stat(&wrapper, "test:///Root/x").await;
                    // The backend's own answer reports size 0.
                    assert_eq!(info.size, Some(if has_folded_page { 42 } else { 0 }));
                    assert_eq!(
                        inner.stats.load(Ordering::SeqCst),
                        usize::from(!has_folded_page)
                    );
                    assert_eq!(inner.lists.load(Ordering::SeqCst), 0);
                    assert_eq!(
                        recorder.take(),
                        [
                            0,
                            1,
                            u64::from(has_folded_page),
                            u64::from(!has_folded_page)
                        ]
                    );
                }
            });
        });
    }

    #[test]
    fn metadata_probe_metrics_do_not_count_rejected_rows_as_hits() {
        let recorder = ProbeRecorder::default();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        metrics::with_local_recorder(&recorder, || {
            runtime.block_on(async {
                for list_backed in [false, true] {
                    let (wrapper, inner) = wrapper(true, list_backed);
                    stat(&wrapper, "test:///Root/x").await;
                    recorder.take();
                    if list_backed {
                        wrapper.cache.invalidate_address(&url("test:///Root/x"));
                    }
                    inner.fail_discovery.store(true, Ordering::SeqCst);
                    stat(&wrapper, "test:///root/x").await;
                    assert_eq!(recorder.take(), [0, 1, 0, u64::from(list_backed)]);
                    assert_eq!(
                        inner.stats.load(Ordering::SeqCst),
                        if list_backed { 1 } else { 2 }
                    );
                }
            });
        });
    }

    #[tokio::test]
    async fn unavailable_root_discovery_skips_stat_and_listing_fills() {
        for fold in [false, true] {
            let (wrapper, inner) = wrapper(fold, true);
            inner.fail_discovery.store(true, Ordering::SeqCst);
            for _ in 0..2 {
                stat(&wrapper, "test:///Root/x").await;
                let items = collect_complete_list_stream(
                    wrapper
                        .list_stream(
                            Request::new(ListRequest {
                                prefix: url("test:///Root/"),
                                options: ListOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .unwrap(),
                    usize::MAX,
                )
                .await
                .unwrap();
                assert_eq!(items.len(), 1);
                assert!(
                    wrapper.cache.is_empty(),
                    "unknown roots must not seed exact rows"
                );
            }
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(inner.lists.load(Ordering::SeqCst), 2);

            inner.fail_discovery.store(false, Ordering::SeqCst);
            stat(&wrapper, "test:///Root/x").await;
            stat(&wrapper, "test:///Root/x").await;
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(inner.lists.load(Ordering::SeqCst), 3);
            assert_eq!(wrapper.cache.len(), 2, "known roots resume caching");
        }
    }

    #[tokio::test]
    async fn failed_folded_hit_discovery_does_not_fill_an_exact_row() {
        let (wrapper, inner) = wrapper(true, false);
        stat(&wrapper, "test:///Root/x").await;
        inner.fail_discovery.store(true, Ordering::SeqCst);
        for _ in 0..2 {
            stat(&wrapper, "test:///root/x").await;
            assert_eq!(
                wrapper.cache.len(),
                1,
                "only the original folded row remains"
            );
        }
        assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
        write_other_case(&wrapper).await;
        assert!(wrapper.cache.is_empty());
    }

    #[tokio::test]
    async fn folded_stat_shares_one_row_and_other_case_write_invalidates_it() {
        let (wrapper, inner) = wrapper(true, false);
        stat(&wrapper, "test:///Root/x").await;
        let root_calls = inner.roots.load(Ordering::SeqCst);
        assert!(root_calls > 0);
        stat(&wrapper, "test:///root/x").await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
        assert_eq!(inner.roots.load(Ordering::SeqCst), root_calls + 1);
        assert_eq!(wrapper.cache.len(), 1);

        write_other_case(&wrapper).await;
        assert!(wrapper.cache.is_empty());
        stat(&wrapper, "test:///Root/x").await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
    }

    #[tokio::test]
    async fn exact_stat_keeps_distinct_rows_and_other_case_write_preserves_them() {
        let (wrapper, inner) = wrapper(false, false);
        stat(&wrapper, "test:///Root/x").await;
        stat(&wrapper, "test:///root/x").await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        assert_eq!(wrapper.cache.len(), 2);
        let root_calls = inner.roots.load(Ordering::SeqCst);

        write_other_case(&wrapper).await;
        stat(&wrapper, "test:///Root/x").await;
        stat(&wrapper, "test:///root/x").await;
        assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        assert_eq!(inner.roots.load(Ordering::SeqCst), root_calls);
        assert_eq!(wrapper.cache.len(), 2);
    }

    #[tokio::test]
    async fn listing_fills_stat_and_list_rows_under_the_roots_case_rule() {
        for fold in [false, true] {
            let (wrapper, inner) = wrapper(fold, false);
            let mut stream = wrapper
                .list_stream(
                    Request::new(ListRequest {
                        prefix: url("test:///Root/"),
                        options: ListOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                stream.next().await.unwrap().unwrap().address,
                url("test:///Root/x")
            );
            assert!(stream.next().await.is_none());
            assert_eq!(wrapper.cache.len(), 2);
            assert_eq!(inner.roots.load(Ordering::SeqCst), 1);

            stat(&wrapper, "test:///Root/x").await;
            assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
            assert_eq!(inner.roots.load(Ordering::SeqCst), 2);
            stat(&wrapper, "test:///root/x").await;
            assert_eq!(inner.stats.load(Ordering::SeqCst), usize::from(!fold));

            // Remove just the per-file rows so the next stat must scan the
            // complete List row, not hit a listing-seeded Stat row.
            wrapper.cache.invalidate_address(&url("test:///Root/x"));
            wrapper.cache.invalidate_address(&url("test:///root/x"));
            assert_eq!(wrapper.cache.len(), 1);
            let root_calls = inner.roots.load(Ordering::SeqCst);
            stat(&wrapper, "test:///root/x").await;
            assert_eq!(inner.stats.load(Ordering::SeqCst), if fold { 0 } else { 2 });
            assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
            if fold {
                assert_eq!(inner.roots.load(Ordering::SeqCst), root_calls + 1);
                write_other_case(&wrapper).await;
                assert!(
                    wrapper.cache.is_empty(),
                    "write reaches the folded List row"
                );
            } else {
                write_other_case(&wrapper).await;
                let root_calls = inner.roots.load(Ordering::SeqCst);
                stat(&wrapper, "test:///Root/x").await;
                assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
                assert_eq!(inner.roots.load(Ordering::SeqCst), root_calls + 1);
            }
        }
    }

    #[tokio::test]
    async fn fresh_list_backed_stat_uses_root_rule_and_validates_folded_hits() {
        let (wrapper, inner) = wrapper(true, true);
        stat(&wrapper, "test:///root/x").await;
        assert_eq!(inner.roots.load(Ordering::SeqCst), 2);
        assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
        stat(&wrapper, "test:///ROOT/x").await;
        assert_eq!(inner.roots.load(Ordering::SeqCst), 3);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
        assert_eq!(wrapper.cache.len(), 2);

        stat_with_fields(&wrapper, "test:///Root/x", InfoFields::ETAG).await;
        assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
        assert_eq!(
            inner.stat_options.lock().unwrap()[0].fields,
            InfoFields::SIZE | InfoFields::ETAG | InfoFields::VERSION | InfoFields::CHECKSUMS
        );
    }

    /// Behind an alias from an https endpoint onto a key scheme, a listing
    /// entry `a+b` and a request for `a%2Bb` are one key. The page cannot
    /// prove the escaped spelling absent, so the backend answers it; a request
    /// no entry decodes to is still an authoritative miss.
    #[tokio::test]
    async fn an_https_listing_does_not_deny_another_spelling_of_an_entry() {
        let (wrapper, inner) = wrapper(false, true);
        *inner.listing.lock().unwrap() = vec![object(url("https://h/dir/a+b"))];
        let stat_of = |address: &str| {
            Request::new(StatRequest {
                address: url(address),
                options: StatOptions::default(),
            })
        };
        wrapper
            .stat(stat_of("https://h/dir/a%2Bb"), None)
            .await
            .unwrap();
        assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1, "the backend answers");
        let error = wrapper
            .stat(stat_of("https://h/dir/other"), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::NotFound);
        assert_eq!(
            inner.stats.load(Ordering::SeqCst),
            1,
            "a plain miss stays a miss"
        );

        // A case-insensitive root folds the decoded key too.
        let (folded, folded_inner) = self::wrapper(true, true);
        *folded_inner.listing.lock().unwrap() = vec![object(url("https://h/dir/A+B"))];
        folded
            .stat(stat_of("https://h/dir/a%2Bb"), None)
            .await
            .unwrap();
        assert_eq!(
            folded_inner.stats.load(Ordering::SeqCst),
            1,
            "the backend answers"
        );
    }

    /// `x;2` is a Storage Service version of `x`: the parent listing holds
    /// only the live `x`, so a listing must never answer it, cold or cached,
    /// literal or percent-encoded.
    #[tokio::test]
    async fn a_version_suffixed_name_reaches_the_backend_stat() {
        let (wrapper, inner) = wrapper(false, true);
        // The url crate keeps `;` literal in a path and `%3B` as written; the
        // stack's canonical spelling decodes `%3B` to `;`. A layer called
        // directly can still see the escape, so the probe reads the decoded
        // name.
        assert_eq!(Url::parse("test:///Root/x;2").unwrap().path(), "/Root/x;2");
        assert_eq!(
            Url::parse("test:///Root/x%3B3").unwrap().path(),
            "/Root/x%3B3"
        );
        assert_eq!(url("test:///Root/x%3B3").path(), "/Root/x;3");
        for (address, stats, lists) in [
            ("test:///Root/x;2", 1, 0),
            ("test:///Root/x%3B3", 2, 0),
            ("test:///Root/x", 2, 1),
            ("test:///Root/x;4", 3, 1),
        ] {
            let address = Url::parse(address).unwrap();
            let info = wrapper
                .stat(
                    Request::new(StatRequest {
                        address: address.clone(),
                        options: StatOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(info.address, address);
            assert_eq!(inner.stats.load(Ordering::SeqCst), stats, "{address}");
            assert_eq!(inner.lists.load(Ordering::SeqCst), lists, "{address}");
        }
    }

    /// A listing may name an object without describing it. The bare entry
    /// keeps the page complete for absence answers but never stands in for
    /// the object's stat: not from the page, and not as a `Stat` row the page
    /// seeded.
    #[tokio::test]
    async fn a_bare_listing_entry_delegates_its_stat() {
        let (wrapper, inner) = wrapper(false, true);
        let mut bare = object(url("test:///Root/bare"));
        bare.size = None;
        *inner.listing.lock().unwrap() = vec![object(url("test:///Root/x")), bare];

        stat(&wrapper, "test:///Root/x").await;
        assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 0);

        let info = stat(&wrapper, "test:///Root/bare").await;
        assert_eq!(
            inner.stats.load(Ordering::SeqCst),
            1,
            "the bare entry delegates"
        );
        assert_eq!(info.size, Some(0), "the backend's stat answers");

        let missing = wrapper
            .stat(
                Request::new(StatRequest {
                    address: url("test:///Root/missing"),
                    options: StatOptions::default(),
                }),
                None,
            )
            .await
            .unwrap_err();
        assert_eq!(missing.code(), ErrorCode::NotFound);
        assert_eq!(
            inner.stats.load(Ordering::SeqCst),
            1,
            "absence still answers"
        );
        assert_eq!(inner.lists.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn stat_rows_keep_versioned_address_separate_under_either_case_rule() {
        for fold in [false, true] {
            let (wrapper, inner) = wrapper(fold, true);
            let first = StatOptions {
                versioned_address: true,
                ..StatOptions::default()
            };
            let second = StatOptions {
                fields: InfoFields::all(),
                versioned_address: false,
            };
            for (address, options) in [
                ("test:///Root/x", first.clone()),
                (
                    if fold {
                        "test:///root/x"
                    } else {
                        "test:///Root/x"
                    },
                    second.clone(),
                ),
            ] {
                wrapper
                    .stat(
                        Request::new(StatRequest {
                            address: url(address),
                            options,
                        }),
                        None,
                    )
                    .await
                    .unwrap();
            }
            assert_eq!(
                inner.stat_options.lock().unwrap().as_slice(),
                &[
                    StatOptions {
                        fields: InfoFields::VERSION | InfoFields::CHECKSUMS,
                        ..first.clone()
                    },
                    second.clone()
                ]
            );
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(inner.lists.load(Ordering::SeqCst), 0);
            let root_calls = inner.roots.load(Ordering::SeqCst);
            for options in [first, second] {
                wrapper
                    .stat(
                        Request::new(StatRequest {
                            address: url("test:///Root/x"),
                            options,
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            }
            assert_eq!(
                inner.roots.load(Ordering::SeqCst),
                root_calls + 2 * usize::from(fold)
            );
            assert_eq!(wrapper.cache.len(), 2);
        }
    }

    #[tokio::test]
    async fn other_case_sweep_fences_a_folded_listing_before_completion() {
        let (wrapper, _) = wrapper(true, false);
        let mut stream = wrapper
            .list_stream(
                Request::new(ListRequest {
                    prefix: url("test:///Root/"),
                    options: ListOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        assert!(stream.next().await.is_some());
        wrapper.invalidate_cached_metadata_subtree(&url("test:///ROOT/"));
        assert!(stream.next().await.is_none());
        assert!(wrapper.cache.is_empty());
    }

    #[test]
    fn folded_page_scan_preserves_file_slashes_and_delegates_directory_nodes() {
        let file = object(url("test:///Root/x/"));
        assert!(matches!(
            MetadataCacheWrapper::find_in_page(
                std::slice::from_ref(&file),
                &url("test:///root/x"),
                true,
                CostFlags::default(),
            ),
            ListBackedStat::NotFound
        ));
        assert!(matches!(
            MetadataCacheWrapper::find_in_page(
                &[file],
                &url("test:///root/x/"),
                true,
                CostFlags::default(),
            ),
            ListBackedStat::Found(_)
        ));
        let directory = ObjectInfo::from((
            url("test:///Root/x/"),
            BackendItemInfo {
                kind: ObjectKind::Directory,
                ..BackendItemInfo::default()
            },
        ));
        assert!(matches!(
            MetadataCacheWrapper::find_in_page(
                &[directory],
                &url("test:///root/x"),
                true,
                CostFlags::default(),
            ),
            ListBackedStat::Unavailable
        ));
    }
}

#[cfg(test)]
mod invalidation_guard_tests {
    use super::*;

    fn seed(cache: &MetadataCache, address: &str, kind: MetadataKind) -> MetadataCacheKey {
        let url = Url::parse(address).unwrap();
        let key = MetadataCacheKey {
            case_folded: false,
            kind,
            principal_id: None,
            address: address.to_string(),
            credential_scope: None,
            versioned_address: false,
        };
        let payload = match kind {
            MetadataKind::Stat => {
                MetadataCachePayload::Stat(ObjectInfo::from((url, BackendItemInfo::default())))
            }
            MetadataKind::List => MetadataCachePayload::List(Vec::new()),
            _ => unreachable!(),
        };
        assert!(cache.insert(key.clone(), payload, CostFlags::default()));
        key
    }

    fn cached(cache: &MetadataCache, key: &MetadataCacheKey) -> bool {
        cache.get(key, CostFlags::default()).hit().is_some()
    }

    #[test]
    fn drop_invalidates_both_addresses_and_containing_lists() {
        let cache = MetadataCache::new(&MetadataCacheConfig::default());
        let source = seed(&cache, "test:///source/item", MetadataKind::Stat);
        let destination = seed(&cache, "test:///destination/item", MetadataKind::Stat);
        let source_list = seed(&cache, "test:///source/", MetadataKind::List);
        let destination_list = seed(&cache, "test:///destination/", MetadataKind::List);
        let unrelated = seed(&cache, "test:///other/item", MetadataKind::Stat);
        let guard = InvalidationGuard::arm(
            &cache,
            vec![
                Url::parse(&source.address).unwrap(),
                Url::parse(&destination.address).unwrap(),
            ],
        );
        assert!(cached(&cache, &source), "arming defers invalidation");
        drop(guard);
        for key in [source, destination, source_list, destination_list] {
            assert!(!cached(&cache, &key), "stale row: {key:?}");
        }
        assert!(cached(&cache, &unrelated));
    }

    #[test]
    fn drop_sweeps_multiple_subtrees_and_spares_textual_siblings() {
        let cache = MetadataCache::new(&MetadataCacheConfig::default());
        let source = Url::parse("test:///source").unwrap();
        let destination = Url::parse("test:///destination/").unwrap();
        let mut affected = Vec::new();
        let mut siblings = Vec::new();
        for prefix in ["test:///source", "test:///destination"] {
            for address in [
                prefix.to_string(),
                format!("{prefix}/"),
                format!("{prefix}/nested/child"),
            ] {
                affected.push(seed(&cache, &address, MetadataKind::Stat));
            }
            affected.push(seed(
                &cache,
                &format!("{prefix}/nested/"),
                MetadataKind::List,
            ));
            siblings.push(seed(
                &cache,
                &format!("{prefix}x/child"),
                MetadataKind::Stat,
            ));
            siblings.push(seed(
                &cache,
                &format!("{prefix}x/nested/"),
                MetadataKind::List,
            ));
        }
        let guard = InvalidationGuard::arm(&cache, vec![source.clone(), destination.clone()])
            .with_subtree(source)
            .with_subtree(destination);
        for key in &affected {
            assert!(cached(&cache, key), "arming defers invalidation: {key:?}");
        }
        drop(guard);
        for key in affected {
            assert!(!cached(&cache, &key), "stale row: {key:?}");
        }
        for key in siblings {
            assert!(cached(&cache, &key), "textual sibling evicted: {key:?}");
        }
    }

    #[test]
    fn disarming_unchanged_preserves_rows_and_generation() {
        let cache = MetadataCache::new(&MetadataCacheConfig::default());
        let stat = seed(&cache, "test:///root/item", MetadataKind::Stat);
        let list = seed(&cache, "test:///root/", MetadataKind::List);
        let generation = cache.generation();
        let mut guard = InvalidationGuard::arm(&cache, vec![Url::parse(&stat.address).unwrap()]);
        guard.disarm_unchanged();
        drop(guard);
        assert!(cached(&cache, &stat));
        assert!(cached(&cache, &list));
        assert_eq!(cache.generation(), generation);
    }

    #[tokio::test]
    async fn dropping_pending_future_sweeps_subtree_and_parent_list() {
        let cache = MetadataCache::new(&MetadataCacheConfig::default());
        let directory = seed(&cache, "test:///root/directory/", MetadataKind::Stat);
        let child = seed(&cache, "test:///root/directory/child", MetadataKind::Stat);
        let child_list = seed(&cache, "test:///root/directory/nested/", MetadataKind::List);
        let parent = seed(&cache, "test:///root/", MetadataKind::List);
        let sibling = seed(&cache, "test:///root/sibling", MetadataKind::Stat);
        let mut mutation = Box::pin(async {
            let address = Url::parse(&directory.address).unwrap();
            let _guard =
                InvalidationGuard::arm(&cache, vec![address.clone()]).with_subtree(address);
            std::future::pending::<()>().await;
        });
        assert!(futures::poll!(&mut mutation).is_pending());
        assert!(cached(&cache, &child));
        drop(mutation);
        for key in [directory, child, child_list, parent] {
            assert!(
                !cached(&cache, &key),
                "stale row after cancellation: {key:?}"
            );
        }
        assert!(cached(&cache, &sibling));
    }

    #[tokio::test]
    async fn unscoped_file_exact_stat_rechecks_owner_when_route_switches_to_scoped_exact_root() {
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

        struct SwitchingExactLayer {
            scoped: AtomicBool,
            stats: AtomicUsize,
        }

        #[async_trait]
        impl Layer for SwitchingExactLayer {
            fn name(&self) -> &str {
                "switching-exact"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor("switching-exact", LayerType::Backend, false)
            }

            async fn root_info_for(
                &self,
                _address: &Url,
                _cx: &Extensions,
                _cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                let mut user_metadata = std::collections::HashMap::new();
                let root = if self.scoped.load(Ordering::SeqCst) {
                    Url::parse("file:///scoped/").unwrap()
                } else {
                    user_metadata.insert(
                        ovstorage_plugin::UNSCOPED_FILE_ROOT_METADATA_KEY.into(),
                        ovstorage_plugin::UNSCOPED_FILE_ROOT_CONFIGURED_CASE.into(),
                    );
                    Url::parse("file:///").unwrap()
                };
                Ok(RootInfo {
                    services: Vec::new(),
                    services_refreshed_at_unix_nanos: 0,
                    root,
                    reads_in_place: true,
                    case_insensitive: false,
                    display_name: None,
                    layer_kind: "file".into(),
                    connection_id: None,
                    owning_target: None,
                    capabilities: Capabilities::empty(),
                    range_read_strategy: Default::default(),
                    source: RouteSource::Static {
                        layer: ovstorage_layer::ConfigLayer::Programmatic,
                    },
                    visible: true,
                    visibility: Default::default(),
                    alias_state: None,
                    icon: None,
                    user_metadata,
                })
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                self.stats.fetch_add(1, Ordering::SeqCst);
                Ok(ObjectInfo {
                    etag_strength: ovstorage_plugin::EtagStrength::Unspecified,
                    address: request.input.address,
                    kind: ObjectKind::File,
                    etag: None,
                    version: None,
                    size: Some(if self.scoped.load(Ordering::SeqCst) {
                        99
                    } else {
                        11
                    }),
                    mtime: None,
                    checksums: Default::default(),
                    effective_permissions: None,
                    system_metadata: None,
                    user_metadata: None,
                    modified_by: None,
                    versioned_address: None,
                })
            }
        }

        let inner = Arc::new(SwitchingExactLayer {
            scoped: AtomicBool::new(false),
            stats: AtomicUsize::new(0),
        });
        let wrapper = MetadataCacheWrapper {
            name: "metadata-cache".to_string(),
            descriptor: descriptor(METADATA_CACHE_KIND, LayerType::Wrapper, false),
            watch_state: CacheWatchState::new(false),
            inner: inner.clone(),
            cache: Arc::new(MetadataCache::new(&MetadataCacheConfig::default())),
        };

        let stat_at = |address: &str| {
            wrapper.stat(
                Request::new(StatRequest {
                    address: Url::parse(address).unwrap(),
                    options: StatOptions::default(),
                }),
                None,
            )
        };

        let first = stat_at("file:///scoped/item.bin").await.unwrap();
        assert_eq!(first.size, Some(11));
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

        let hit = stat_at("file:///scoped/item.bin").await.unwrap();
        assert_eq!(hit.size, Some(11));
        assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

        // Route changes to a more-specific exact owner without invalidating the
        // metadata cache: the unscoped row's ownership recheck must reject it.
        inner.scoped.store(true, Ordering::SeqCst);
        let after = stat_at("file:///scoped/item.bin").await.unwrap();
        assert_eq!(after.size, Some(99));
        assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
    }
}
