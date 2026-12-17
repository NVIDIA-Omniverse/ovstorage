// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Metadata cache with TTL and notification-driven invalidation.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;

use ovstorage_layer::{
    InfoFields, ListOptions, ObjectInfo, ObjectKind, Result, StatOptions, Url,
    address::case_fold_path, node_address, node_spellings,
};

pub const DEFAULT_TTL: Duration = Duration::from_secs(30);
/// Budget is counted in **ObjectInfos**: a Stat entry charges 1, a
/// List/ListVersions entry charges one per item it carries. 65536 is
/// roughly 32–64 MB at typical ObjectInfo sizes.
pub const DEFAULT_MAX_ENTRIES: usize = 65536;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetadataKind {
    Stat,
    List,
    ListVersions,
}

/// The set of metadata fields a cache row holds or a request names.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct CostFlags {
    pub fields: InfoFields,
}

impl CostFlags {
    /// True when the row holds every requested field.
    #[must_use]
    pub fn covers(self, requested: CostFlags) -> bool {
        self.fields.contains(requested.fields)
    }

    #[must_use]
    pub fn union(self, other: CostFlags) -> CostFlags {
        CostFlags {
            fields: self.fields | other.fields,
        }
    }

    /// True when the field set is empty.
    #[must_use]
    pub fn is_empty(self) -> bool {
        self.fields.is_empty()
    }

    /// Add these fields to the caller's stat request.
    pub fn widen_stat(self, options: &mut StatOptions) {
        options.fields |= self.fields;
    }
}

impl From<&StatOptions> for CostFlags {
    fn from(options: &StatOptions) -> Self {
        Self {
            fields: options.fields,
        }
    }
}

impl From<&ListOptions> for CostFlags {
    fn from(options: &ListOptions) -> Self {
        Self {
            fields: options.fields,
        }
    }
}

/// The size, modification time and etag a listed file lacks.
///
/// A listing entry answers for these three only when it carries them. A
/// listing protocol may leave one out of an entry while a direct stat of the
/// object reports it (the Storage API's `ResourceInfo` makes each optional),
/// so its absence from an entry is not taken as the object having no value:
/// the entry's row covers the declared fields less these, and a stat that
/// asks for a missing one reaches the backend.
pub fn listed_stat_facts_missing(info: &ObjectInfo) -> InfoFields {
    let mut missing = InfoFields::empty();
    for (field, present) in [
        (InfoFields::SIZE, info.size.is_some()),
        (InfoFields::MTIME, info.mtime.is_some()),
        (InfoFields::ETAG, info.etag.is_some()),
    ] {
        if !present {
            missing |= field;
        }
    }
    missing
}

/// `fields` less `removed`.
fn without(fields: InfoFields, removed: InfoFields) -> InfoFields {
    InfoFields::from_bits_truncate(fields.bits() & !removed.bits())
}

/// Additional coverage for a particular file in a completed listing. A
/// backend may omit requested fields. A partial system map can supply its
/// content type. Only the root declaration certifies a complete system map
/// or checksum set.
fn supplied_listing_fields(info: &ObjectInfo, requested: InfoFields) -> InfoFields {
    if requested.is_empty() {
        return InfoFields::empty();
    }
    let content_type = info
        .system_metadata
        .as_ref()
        .is_some_and(|map| map.contains_key("content-type"));
    let mut supplied = InfoFields::empty();
    for (field, present) in [
        (InfoFields::SIZE, info.size.is_some()),
        (InfoFields::MTIME, info.mtime.is_some()),
        (InfoFields::ETAG, info.etag.is_some()),
        (InfoFields::VERSION, info.version.is_some()),
        (InfoFields::CONTENT_TYPE, content_type),
        (
            InfoFields::PERMISSIONS,
            info.effective_permissions.is_some(),
        ),
        (InfoFields::USER_METADATA, info.user_metadata.is_some()),
        (InfoFields::MODIFIED_BY, info.modified_by.is_some()),
    ] {
        if present {
            supplied |= field;
        }
    }
    supplied & requested
}

/// Outcome of [`MetadataCache::get`].
///
/// `Hit` carries the payload by value like [`MetadataCachePayload`] itself; a
/// hit is one clone out of the cache either way, and a box would add an
/// allocation per hit to save the stack of a `Miss`.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum MetadataLookup {
    /// A live row that holds every requested field.
    Hit(MetadataCachePayload),
    /// A live row is missing at least one requested field. `stored` names
    /// all fields it holds so the caller can refetch their union with the request.
    Narrower { stored: CostFlags },
    /// No live row: absent, or expired and evicted here.
    Miss,
}

impl MetadataLookup {
    /// The payload of a [`MetadataLookup::Hit`], `None` otherwise.
    #[must_use]
    pub fn hit(self) -> Option<MetadataCachePayload> {
        match self {
            Self::Hit(payload) => Some(payload),
            Self::Narrower { .. } | Self::Miss => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct MetadataCacheKey {
    pub kind: MetadataKind,
    /// Identifies the principal a cached result was authorized and computed
    /// for. Under authorization, **every** kind is principal-dependent: a
    /// stat can be denied (so even an object's existence and metadata are
    /// privileged), `effective_permissions` reflects *this* principal's
    /// rights, and list pages are access-filtered. Leaving this `None` shares
    /// one entry across principals and leaks data — the multi-principal broker
    /// must always set it. `None` is correct only when a single identity
    /// consumes the cache (direct-library use with no per-request
    /// authorization).
    pub principal_id: Option<String>,
    /// The address with userinfo removed, so the two spellings of one node
    /// share a row and an invalidation written without a credential reaches
    /// one written with it.
    ///
    /// The credential does not vanish with it — see [`Self::credential_scope`],
    /// which keeps it out of this field and still out of the shared row.
    pub address: String,
    /// True when this row was filled for a root that matches case-insensitively.
    /// `address` is then `node_address(&case_fold_path(url))`, or the folded
    /// directory spelling for List rows; use [`folded_key_address`] or
    /// [`folded_list_key_address`] to construct it.
    ///
    /// Exact probes never hit folded rows, and folded probes never hit exact
    /// rows. This keeps `s3://b/Data/x` and `s3://b/data/x` separate for exact
    /// roots while `file:///C:/x` and `file:///c:/x` share a row for folded roots.
    pub case_folded: bool,
    /// A digest of any credential the address carried, and `None` when it
    /// carried none.
    ///
    /// **Userinfo is not part of node identity but it IS part of what a
    /// response means.** `plugin-http` hands the dispatch URL whole to
    /// `reqwest`, which turns `user:pass` in the authority into an
    /// `Authorization: Basic` header — so the origin answers one credential
    /// with `200` and another with `403`, and `principal_id` cannot tell them
    /// apart: it comes only from the request extension and is `None` for every
    /// direct-library caller. Folding the credential into [`Self::address`]
    /// would let one caller's `stat` — existence, size, etag, user metadata —
    /// and one caller's whole `list` page be served to another who was never
    /// authenticated for them.
    ///
    /// A digest rather than the credential itself: the key is cloned into
    /// eviction victim lists and appears in trace fields.
    pub credential_scope: Option<u64>,
    /// The request's versioned-address flag changes what the response means
    /// for the same node. Nucleus and the Omniverse Storage Service client
    /// can report the pinned version's etag, size, and mtime. Flagged and
    /// unflagged rows coexist and each serves only its own flag value.
    /// Node identity is independent of this field. `FenceScope::covers`
    /// ignores it along with `principal_id` and `credential_scope`, so an
    /// invalidation reaches both rows.
    pub versioned_address: bool,
}

/// The node address used by a cache key for a case-insensitive root.
/// Only the ASCII path is folded; credentials are removed by [`node_address`].
#[must_use]
pub fn folded_key_address(url: &Url) -> String {
    node_address(&case_fold_path(url))
}

/// Find the file described by a stat address under a listing's case rule.
pub fn listed_file<'a>(
    items: &'a [ObjectInfo],
    address: &Url,
    case_folded: bool,
) -> Option<&'a ObjectInfo> {
    let key_address = |url: &Url| {
        if case_folded {
            folded_key_address(url)
        } else {
            node_address(url)
        }
    };
    let requested_address = key_address(address);
    items.iter().find(|item| {
        item.kind == ObjectKind::File && key_address(&item.address) == requested_address
    })
}

/// The directory spelling used by a List key for a case-insensitive root.
/// Shares the folded node spellings used by invalidation scopes.
#[must_use]
pub fn folded_list_key_address(prefix: &Url) -> String {
    node_spellings(&case_fold_path(prefix)).1
}

/// The credential-scope component for `url`, or `None` when it carries none.
///
/// Callers building a [`MetadataCacheKey`] should use this rather than hashing
/// by hand, so every cache row agrees about what a credential is.
#[must_use]
pub fn credential_scope(url: &Url) -> Option<u64> {
    use std::hash::{Hash, Hasher};

    if url.username().is_empty() && url.password().is_none() {
        return None;
    }
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    url.username().hash(&mut hasher);
    url.password().hash(&mut hasher);
    Some(hasher.finish())
}

#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
pub enum MetadataCachePayload {
    Stat(ObjectInfo),
    /// A complete directory listing: every entry the stream yielded before it
    /// ended naturally. A listing that was dropped or failed part-way is never
    /// stored, so a `List` row is always authoritative for its directory.
    List(Vec<ObjectInfo>),
    ListVersions(Vec<ObjectInfo>),
}

/// Provenance of the root that produced a cached metadata row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProducingRoot {
    pub root: Arc<Url>,
    /// True when the row came from a synthetic unscoped file root, whose
    /// ownership must be rechecked even across exact-to-exact route changes.
    pub unscoped_file: bool,
}

#[derive(Clone, Debug)]
struct Entry {
    payload: Arc<MetadataCachePayload>,
    /// Exact root spelling that produced the row. Folded keys and synthetic
    /// unscoped file roots can overlap with narrower owners, so callers must
    /// compare this with the selected root before reusing the row.
    producing_root: Option<ProducingRoot>,
    inserted_at: Instant,
    last_accessed: Instant,
    ttl: Duration,
    /// ObjectInfos this entry charges to the cache budget.
    /// Stat=1, List/ListVersions=one per item.
    size: usize,
    flags: CostFlags,
    /// On a List row, fields whose presence can be checked on a selected file.
    requested_list_fields: InfoFields,
}

/// Invalidation scopes retained for the fence check. Bounds the memory the
/// log can hold, not correctness: a fill whose observed generation predates
/// the oldest retained record is dropped conservatively, exactly as the
/// cache-wide fence would have dropped it, and
/// `ovstorage_metadata_cache_fence_log_overflows_total` counts each such
/// drop so operators can see the bound being hit.
///
/// Sized for a fill that lives one multi-second backend round trip while the
/// rest of the host writes or watches at full speed: a mutation records two
/// scopes and a watch event two or three, so this holds roughly two thousand
/// intervening writes. Each scope retains up to four address strings, so
/// memory usage scales with address length as well as the retained count.
const FENCE_LOG_CAP: usize = 4096;

/// What one explicit invalidation covered. [`FenceScope::covers`] *is* the
/// removal predicate: each invalidation builds its scope first, removes via
/// `covers`, and records the same scope, so the fence drops a fill if and
/// only if the removal would have removed the row the fill is about to store.
#[derive(Clone, Debug)]
enum FenceScope {
    /// [`MetadataCache::invalidate_address`]: both spellings of one node.
    Node {
        bare: String,
        slashed: String,
        folded_bare: String,
        folded_slashed: String,
    },
    /// [`MetadataCache::invalidate_prefix`]: the prefix and everything under it.
    Prefix { exact: String, folded: String },
    /// [`MetadataCache::invalidate_lists_containing`]: `List` rows at or above
    /// the changed address.
    ListsContaining { exact: String, folded: String },
    /// [`MetadataCache::invalidate_all`].
    All,
}

impl FenceScope {
    /// True when the invalidation this scope records removes a row stored
    /// under `key`. The invalidations remove through this predicate, so scope
    /// and removal cannot drift apart. Both ignore `versioned_address`.
    fn covers(&self, key: &MetadataCacheKey) -> bool {
        match self {
            Self::Node {
                bare,
                slashed,
                folded_bare,
                folded_slashed,
            } => {
                let (bare, slashed) = if key.case_folded {
                    (folded_bare, folded_slashed)
                } else {
                    (bare, slashed)
                };
                key.address == *bare || key.address == *slashed
            }
            Self::Prefix { exact, folded } => {
                let needle = if key.case_folded { folded } else { exact };
                is_under_prefix(&key.address, needle)
            }
            Self::ListsContaining { exact, folded } => {
                let target = if key.case_folded { folded } else { exact };
                key.kind == MetadataKind::List && is_under_prefix(target, &key.address)
            }
            Self::All => true,
        }
    }

    /// True when this scope could cover *some* key whose address's path sits
    /// at or under `dir`'s path. [`MetadataCache::insert_page_if_current`]
    /// filters the raced window through this once per page, so the per-row
    /// replay only walks scopes that can matter to the page at all.
    ///
    /// The test is on paths alone, queries ignored, and that is what makes it
    /// sound to skip a scope: a query in a scope only *narrows* what
    /// [`Self::covers`] reaches (it adds an equality constraint), so any scope
    /// that covers a key under `dir` relates to `dir` by path — a `Node` or
    /// `ListsContaining` address inside the subtree, a `Prefix` that is an
    /// ancestor-or-self of `dir` or sits inside it. Filtering on the covering
    /// predicate itself would instead drop a pinned ancestor prefix (its query
    /// fails the equality against `dir` while matching a pinned row below) and
    /// resurrect the row it removed.
    ///
    /// Both spellings participate because `dir` can name either an exact or
    /// a folded page. False positives are resolved by [`Self::covers`], which
    /// selects the spelling for each row and keeps exact rows isolated.
    fn may_cover_under(&self, dir: &str) -> bool {
        match self {
            Self::Node {
                bare, folded_bare, ..
            } => path_is_under(bare, dir) || path_is_under(folded_bare, dir),
            Self::Prefix { exact, folded } => {
                path_is_under(dir, exact)
                    || path_is_under(exact, dir)
                    || path_is_under(dir, folded)
                    || path_is_under(folded, dir)
            }
            Self::ListsContaining { exact, folded } => {
                path_is_under(exact, dir) || path_is_under(folded, dir)
            }
            Self::All => true,
        }
    }
}

#[derive(Default)]
struct CacheState {
    entries: HashMap<MetadataCacheKey, Entry>,
    /// Sum of `Entry::size` across all entries. Maintained inline so
    /// inserts/evictions don't have to re-scan.
    current_size: usize,
    /// The invalidation generation: advanced by every explicit invalidation
    /// (never by TTL expiry or LRU eviction, which assert nothing about the
    /// backend). Advanced under the same lock as the removals, so a fill
    /// fenced with [`MetadataCache::insert_if_current`] can never land between
    /// an invalidation's removal and its bump.
    ///
    /// The counter alone is cache-wide, but the fence is not: `fence_log`
    /// records what each bump covered, and a fill is dropped only when an
    /// intervening invalidation covers its own key. This is the metadata-key
    /// analogue of the byte cache's per-address `ByteCacheGenerations`
    /// (`GenerationMap` / `bump_generations_under_prefix` in
    /// `ovstorage-plugin-cache/src/byte_cache.rs`), which fences its in-flight
    /// tees the same way; the shapes differ because that map is keyed by the
    /// bounded set of in-flight tees while this log is keyed by the bounded
    /// set of recent invalidations.
    generation: u64,
    /// The scopes of the last [`FENCE_LOG_CAP`] invalidations, oldest first.
    /// Positional: every bump of `generation` pushes exactly one scope, so a
    /// fill that observed generation `g` finds the invalidations it raced in
    /// the last `generation - g` slots (or fell behind the cap and is dropped
    /// conservatively). See [`MetadataCache::insert_if_current`].
    fence_log: VecDeque<FenceScope>,
    /// Collect-and-sort eviction passes run by [`MetadataCache`]'s
    /// `make_room_locked`. Lets a test assert that a whole page fill pays for
    /// at most one pass.
    #[cfg(test)]
    eviction_passes: usize,
}

impl CacheState {
    /// Advance the generation and remember what the invalidation covered.
    /// Called under the state lock by every explicit invalidation, alongside
    /// its removals.
    fn record_invalidation(&mut self, scope: FenceScope) {
        self.generation = self.generation.wrapping_add(1);
        if self.fence_log.len() == FENCE_LOG_CAP {
            self.fence_log.pop_front();
        }
        self.fence_log.push_back(scope);
    }
}

/// Outcome of [`MetadataCache::insert_if_current`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FencedInsert {
    /// The row is stored.
    Stored,
    /// Dropped by [`MetadataCache::insert`]'s own budget rule: the payload is
    /// larger than the whole cache. Not an invalidation — the caller's
    /// registration bookkeeping cares, its fence logging does not.
    Oversized,
    /// Dropped because an invalidation covering the fill's key landed after
    /// the caller captured [`MetadataCache::generation`]. The caller owns the
    /// log line: it knows the request this fill served.
    Fenced,
}

/// Outcome of [`MetadataCache::insert_page_if_current`], aggregated across the
/// page: the two facts a listing fill acts on. `stored` gates the watch
/// registration ("is anything from this page in the cache"), `fenced` gates
/// the one-per-page trace line. Per-row outcomes are deliberately not
/// reported; a page is filled and logged as a unit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FencedPageInsert {
    /// At least one row was stored.
    pub stored: bool,
    /// At least one row was dropped by the fence.
    pub fenced: bool,
}

pub struct MetadataCache {
    /// `Mutex` rather than `RwLock` because every `get` updates
    /// `last_accessed` to drive LRU eviction — there are no read-only paths.
    state: Mutex<CacheState>,
    max_entries: usize,
    ttl: Duration,
    invalidation_handles: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl MetadataCache {
    pub fn new(config: &MetadataCacheConfig) -> Self {
        let max_entries = config.max_entries.unwrap_or(DEFAULT_MAX_ENTRIES).max(1);
        let ttl = config
            .ttl_seconds
            .map(Duration::from_secs)
            .unwrap_or(DEFAULT_TTL);
        tracing::info!(
            target: "ovstorage.metadata_cache",
            max_entries,
            ttl_secs = ttl.as_secs(),
            "metadata cache initialized"
        );
        Self {
            state: Mutex::new(CacheState::default()),
            max_entries,
            ttl,
            invalidation_handles: Mutex::new(Vec::new()),
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Total `ObjectInfo` budget; a payload larger than this is never stored.
    pub fn max_entries(&self) -> usize {
        self.max_entries
    }

    /// Look up `key` for a request asking for `requested`.
    ///
    /// A live row answers when it holds every requested field. Otherwise it
    /// reports its held fields in [`MetadataLookup::Narrower`] so the caller
    /// can refetch the union. A hit updates `last_accessed`. TTL expiry
    /// evicts the stale entry.
    pub fn get(&self, key: &MetadataCacheKey, requested: CostFlags) -> MetadataLookup {
        self.get_with_root(key, requested).0
    }

    /// [`Self::get`] together with the root that produced the row, captured
    /// under the same lock as the payload and its held fields. A separate root lookup
    /// could observe a replacement row's provenance and accept metadata from
    /// a different root. Misses carry no root.
    pub fn get_with_root(
        &self,
        key: &MetadataCacheKey,
        requested: CostFlags,
    ) -> (MetadataLookup, Option<Arc<Url>>) {
        let result = self.probe_with_root(key, requested);
        Self::record_lookup(key, &result.0);
        result
    }

    /// [`Self::get_with_root`] without recording a hit or miss. TTL eviction
    /// and hit-driven LRU updates still apply. Callers trying alternate keys
    /// use this for each candidate, validate its provenance, then call
    /// [`Self::record_lookup`] once for the logical probe's accepted outcome.
    pub fn probe_with_root(
        &self,
        key: &MetadataCacheKey,
        requested: CostFlags,
    ) -> (MetadataLookup, Option<Arc<Url>>) {
        let (lookup, root) = self.probe(key, requested, None);
        (lookup, root.map(|p| p.root))
    }

    /// [`Self::probe_with_root`] returning full [`ProducingRoot`] provenance.
    pub fn probe_with_producing_root(
        &self,
        key: &MetadataCacheKey,
        requested: CostFlags,
    ) -> (MetadataLookup, Option<ProducingRoot>) {
        self.probe(key, requested, None)
    }

    /// Probe a parent page for a stat. Guaranteed fields can return the
    /// whole page. If the request needs additional fields, only the matching
    /// file can supply them and is returned as a Stat payload.
    pub fn probe_list_for_stat(
        &self,
        key: &MetadataCacheKey,
        requested: CostFlags,
        address: &Url,
    ) -> (MetadataLookup, Option<Arc<Url>>) {
        let (lookup, root) = self.probe(key, requested, Some(address));
        (lookup, root.map(|p| p.root))
    }

    /// [`Self::probe_list_for_stat`] returning full [`ProducingRoot`] provenance.
    pub fn probe_list_for_stat_with_producing_root(
        &self,
        key: &MetadataCacheKey,
        requested: CostFlags,
        address: &Url,
    ) -> (MetadataLookup, Option<ProducingRoot>) {
        self.probe(key, requested, Some(address))
    }

    fn probe(
        &self,
        key: &MetadataCacheKey,
        requested: CostFlags,
        list_file: Option<&Url>,
    ) -> (MetadataLookup, Option<ProducingRoot>) {
        let mut state = self.state.lock();
        let Some(entry) = state.entries.get_mut(key) else {
            return (MetadataLookup::Miss, None);
        };
        if entry.inserted_at.elapsed() >= entry.ttl {
            let size = entry.size;
            state.entries.remove(key);
            state.current_size = state.current_size.saturating_sub(size);
            return (MetadataLookup::Miss, None);
        }
        if list_file.is_some() && !matches!(entry.payload.as_ref(), MetadataCachePayload::List(_)) {
            return (MetadataLookup::Miss, None);
        }
        let producing_root = entry.producing_root.clone();
        let mut stored = entry.flags;
        if stored.covers(requested) {
            entry.last_accessed = Instant::now();
            let payload = Arc::clone(&entry.payload);
            drop(state);
            return (MetadataLookup::Hit((*payload).clone()), producing_root);
        }

        let requested_list_fields = entry.requested_list_fields;
        let Some(address) = list_file else {
            return (MetadataLookup::Narrower { stored }, producing_root);
        };
        if !(stored.fields | requested_list_fields).contains(requested.fields) {
            return (MetadataLookup::Narrower { stored }, producing_root);
        }

        // Scan the immutable page outside the cache lock. Its root and field
        // masks belong to the same snapshot even if another listing replaces it.
        let page = Arc::clone(&entry.payload);
        drop(state);
        if let MetadataCachePayload::List(items) = page.as_ref()
            && let Some(file) = listed_file(items, address, key.case_folded)
        {
            stored.fields = without(stored.fields, listed_stat_facts_missing(file))
                | supplied_listing_fields(file, requested_list_fields);
            if stored.covers(requested) {
                if let Some(current) = self.state.lock().entries.get_mut(key)
                    && Arc::ptr_eq(&current.payload, &page)
                {
                    current.last_accessed = Instant::now();
                }
                return (
                    MetadataLookup::Hit(MetadataCachePayload::Stat(file.clone())),
                    producing_root,
                );
            }
        }
        (MetadataLookup::Narrower { stored }, producing_root)
    }

    /// Record one logical lookup after alternate keys and root ownership have
    /// been checked. Rejected candidates are misses, even when the underlying
    /// row exists: they cannot answer the caller's request.
    pub fn record_lookup(key: &MetadataCacheKey, lookup: &MetadataLookup) {
        match lookup {
            MetadataLookup::Miss => return record_miss(key, false),
            MetadataLookup::Narrower { .. } => return record_miss(key, true),
            MetadataLookup::Hit(_) => {}
        }
        tracing::event!(
            target: "ovstorage.metadata_cache",
            tracing::Level::DEBUG,
            cache.hit = true,
            cache.kind = "metadata",
            cache.operation = operation_label(key.kind),
            address = %redacted_key_address(&key.address),
            "metadata cache hit"
        );
        metrics::counter!(
            "ovstorage_metadata_cache_hits_total",
            "kind" => operation_label(key.kind)
        )
        .increment(1);
    }

    /// Store `payload` with the fields it holds. Returns whether the cache
    /// retained the payload.
    ///
    /// A refresh replaces both the payload and its held fields. If the fresh
    /// row holds fewer fields, a later request can widen it again.
    ///
    /// Callers that register side state keyed on "this address is cached" need
    /// the answer: an oversized payload is dropped here after the prior value
    /// has already been removed, so a caller that assumes storage would be
    /// registering for an entry that does not exist.
    pub fn insert(
        &self,
        key: MetadataCacheKey,
        payload: MetadataCachePayload,
        flags: CostFlags,
    ) -> bool {
        let mut state = self.state.lock();
        Self::insert_locked(
            &mut state,
            self.max_entries,
            self.ttl,
            key,
            payload,
            flags,
            None,
        )
    }

    /// The invalidation generation a fenced fill must capture BEFORE its
    /// upstream fetch begins. See [`Self::insert_if_current`].
    pub fn generation(&self) -> u64 {
        self.state.lock().generation
    }

    /// [`Self::insert`], fenced against invalidations that ran after the
    /// caller captured [`Self::generation`] and that cover the fill's own key:
    /// such a payload is dropped and [`FencedInsert::Fenced`] is returned.
    ///
    /// This is the resurrection guard for asynchronous fills. Every fill here
    /// stores the response of an upstream call issued strictly earlier, so an
    /// invalidation that lands between the upstream snapshot and the store —
    /// a caller's subtree sweep, a mutation's parent-listing drop, a watch
    /// event — must win over the fill, or the row it just removed comes back
    /// stale and is served until TTL. The check runs under the same lock as
    /// the store, so there is no window between it and the insert.
    ///
    /// The fence is scoped, not cache-wide: each intervening invalidation is
    /// replayed from `fence_log` against this key with the same predicate its
    /// removal used, so mutations and watch events in unrelated subtrees do
    /// not drop this fill. A single generation counter would make every
    /// mutation- and watch-driven bump — two per write, two or three per watch
    /// event — fence every concurrent fill, and under steady write or watch
    /// load the cache would stop retaining unrelated rows entirely. When more
    /// invalidations landed during the fill than the bounded log holds
    /// (`FENCE_LOG_CAP`), the drop is conservative, as a cache-wide fence
    /// would be, and is counted in
    /// `ovstorage_metadata_cache_fence_log_overflows_total`.
    pub fn insert_if_current(
        &self,
        key: MetadataCacheKey,
        payload: MetadataCachePayload,
        flags: CostFlags,
        observed_generation: u64,
    ) -> FencedInsert {
        self.insert_if_current_with_root(key, payload, flags, observed_generation, None)
    }

    /// [`Self::insert_if_current`] with the root that produced the payload.
    /// Payload and provenance are stored or fenced together, so a replacement
    /// cannot retain the previous row's root.
    pub fn insert_if_current_with_root(
        &self,
        key: MetadataCacheKey,
        payload: MetadataCachePayload,
        flags: CostFlags,
        observed_generation: u64,
        producing_root: Option<Arc<Url>>,
    ) -> FencedInsert {
        self.insert_if_current_with_producing_root(
            key,
            payload,
            flags,
            observed_generation,
            producing_root.map(|root| ProducingRoot {
                root,
                unscoped_file: false,
            }),
        )
    }

    /// [`Self::insert_if_current_with_root`] with full [`ProducingRoot`]
    /// provenance.
    pub fn insert_if_current_with_producing_root(
        &self,
        key: MetadataCacheKey,
        payload: MetadataCachePayload,
        flags: CostFlags,
        observed_generation: u64,
        producing_root: Option<ProducingRoot>,
    ) -> FencedInsert {
        let mut state = self.state.lock();
        let missed = state.generation.wrapping_sub(observed_generation);
        if missed != 0 {
            let log_len = state.fence_log.len() as u64;
            if missed > log_len {
                // The scopes this fill raced fell off the bounded log, so
                // whether one covered its key is unknowable; the counter is
                // the operator's signal that the bound — not a covering
                // invalidation — is dropping fills.
                metrics::counter!(crate::observer::METADATA_CACHE_FENCE_LOG_OVERFLOWS_TOTAL)
                    .increment(1);
                return FencedInsert::Fenced;
            }
            let seen = state.fence_log.len() - missed as usize;
            if state
                .fence_log
                .iter()
                .skip(seen)
                .any(|scope| scope.covers(&key))
            {
                return FencedInsert::Fenced;
            }
        }
        if Self::insert_locked(
            &mut state,
            self.max_entries,
            self.ttl,
            key,
            payload,
            flags,
            producing_root,
        ) {
            FencedInsert::Stored
        } else {
            FencedInsert::Oversized
        }
    }

    /// [`Self::insert_if_current`] for one listing page: every row of `rows`
    /// is fenced on the same `observed_generation`, under one lock
    /// acquisition. `dir` is the directory address the page describes — the
    /// spelling the page's `List` row is keyed on.
    ///
    /// This exists for lock hold time, not correctness: it fences row for row
    /// exactly what per-row [`Self::insert_if_current`] fences. A page of N
    /// rows filled per-row replays the whole raced window against every row —
    /// N×M `covers` compares under the state lock in precisely the
    /// steady-write-during-slow-listing case the scoped fence exists for. Here
    /// the raced window is computed once and filtered once through
    /// `FenceScope::may_cover_under`, so scopes in unrelated subtrees cost one
    /// path compare per page instead of one `covers` per row, and a
    /// whole-cache clear in the window fences the whole page in one scan.
    ///
    /// Eviction is also paid once: the rows that pass the fence are summed and
    /// `make_room_locked` runs its collect-and-sort pass at most once for the
    /// page. Per-row storage would run that pass — which walks and clones
    /// every cached key — for each row landing on a full cache, and a large
    /// page would hold the state lock through all of them, stalling every
    /// concurrent `get`, invalidation, and fence-generation read for the whole
    /// page.
    ///
    /// The filtered window is sound only for a key whose address's path sits
    /// under `dir` — the property the filter is derived from — so a row keyed
    /// elsewhere (nothing in-repo produces one) falls back to the full window.
    ///
    /// A fill that outlived the bounded log is dropped whole, one overflow
    /// count for the page: the counter tallies dropped fills, and the page is
    /// one fill.
    pub fn insert_page_if_current(
        &self,
        dir: &str,
        rows: Vec<(MetadataCacheKey, MetadataCachePayload)>,
        flags: CostFlags,
        observed_generation: u64,
    ) -> FencedPageInsert {
        self.insert_page_if_current_with_root(dir, rows, flags, observed_generation, None)
    }

    /// [`Self::insert_page_if_current`] with the root that produced every row
    /// in the page, including the per-entry Stat rows. Each admitted row owns
    /// its provenance so invalidation and eviction remove both together.
    pub fn insert_page_if_current_with_root(
        &self,
        dir: &str,
        rows: Vec<(MetadataCacheKey, MetadataCachePayload)>,
        flags: CostFlags,
        observed_generation: u64,
        producing_root: Option<Arc<Url>>,
    ) -> FencedPageInsert {
        self.insert_listing_if_current(
            dir,
            rows,
            flags,
            InfoFields::empty(),
            observed_generation,
            producing_root,
        )
    }

    /// Insert a completed listing with both its guaranteed fields and the
    /// fields requested upstream. Each file gains coverage for requested
    /// fields actually present on that file.
    pub fn insert_listing_if_current(
        &self,
        dir: &str,
        rows: Vec<(MetadataCacheKey, MetadataCachePayload)>,
        flags: CostFlags,
        requested_list_fields: InfoFields,
        observed_generation: u64,
        producing_root: Option<Arc<Url>>,
    ) -> FencedPageInsert {
        self.insert_listing_if_current_with_producing_root(
            dir,
            rows,
            flags,
            requested_list_fields,
            observed_generation,
            producing_root.map(|root| ProducingRoot {
                root,
                unscoped_file: false,
            }),
        )
    }

    /// [`Self::insert_listing_if_current`] with full [`ProducingRoot`]
    /// provenance.
    pub fn insert_listing_if_current_with_producing_root(
        &self,
        dir: &str,
        rows: Vec<(MetadataCacheKey, MetadataCachePayload)>,
        flags: CostFlags,
        requested_list_fields: InfoFields,
        observed_generation: u64,
        producing_root: Option<ProducingRoot>,
    ) -> FencedPageInsert {
        let mut state = self.state.lock();
        let missed = state.generation.wrapping_sub(observed_generation);
        let mut outcome = FencedPageInsert::default();
        // An empty page is a no-op: nothing to store and nothing a fence
        // could drop, so it must not tick the overflow counter — that counter
        // tallies dropped fills.
        if rows.is_empty() {
            return outcome;
        }
        // Indices into `fence_log` of raced scopes that can reach a key under
        // `dir`. Indices stay valid across the inserts below: only an
        // invalidation pushes to the log, and we hold the lock.
        let mut kept = Vec::new();
        let mut seen = 0;
        if missed != 0 {
            let log_len = state.fence_log.len() as u64;
            if missed > log_len {
                metrics::counter!(crate::observer::METADATA_CACHE_FENCE_LOG_OVERFLOWS_TOTAL)
                    .increment(1);
                outcome.fenced = true;
                return outcome;
            }
            seen = state.fence_log.len() - missed as usize;
            for (index, scope) in state.fence_log.iter().enumerate().skip(seen) {
                if matches!(scope, FenceScope::All) {
                    outcome.fenced = true;
                    return outcome;
                }
                if scope.may_cover_under(dir) {
                    kept.push(index);
                }
            }
        }
        // Rows that pass the fence, sized. Their budget need is summed so the
        // eviction below runs its collect-and-sort pass once for the page:
        // storing each row through `insert_locked` would instead run one pass
        // per row that needs room, all under this one lock acquisition, and a
        // large page landing on a full cache would stall every concurrent
        // lookup for the whole page.
        let mut admitted = Vec::with_capacity(rows.len());
        let mut needed = 0usize;
        for (key, payload) in rows {
            let covered = if missed == 0 {
                false
            } else if path_is_under(&key.address, dir) {
                kept.iter()
                    .any(|&index| state.fence_log[index].covers(&key))
            } else {
                state
                    .fence_log
                    .iter()
                    .skip(seen)
                    .any(|scope| scope.covers(&key))
            };
            if covered {
                outcome.fenced = true;
                continue;
            }
            let Some(row) = Self::admit_locked(&mut state, self.max_entries, key, payload) else {
                continue;
            };
            needed += row.2;
            admitted.push(row);
        }
        Self::make_room_locked(&mut state, self.max_entries, needed);
        let now = Instant::now();
        for (key, payload, size) in admitted {
            // A page whose admitted rows together exceed the whole budget
            // keeps its head — the `List` row and the leading per-file rows —
            // and drops the rest, like the oversized single row above.
            if state.current_size + size > self.max_entries {
                continue;
            }
            let mut row_flags = flags;
            if let MetadataCachePayload::Stat(file) = &payload {
                row_flags.fields = without(row_flags.fields, listed_stat_facts_missing(file))
                    | supplied_listing_fields(file, requested_list_fields);
            }
            if let Some(replaced) = state.entries.insert(
                key,
                Entry {
                    payload: Arc::new(payload),
                    producing_root: producing_root.clone(),
                    inserted_at: now,
                    last_accessed: now,
                    ttl: self.ttl,
                    size,
                    flags: row_flags,
                    requested_list_fields,
                },
            ) {
                state.current_size = state.current_size.saturating_sub(replaced.size);
            }
            state.current_size += size;
            outcome.stored = true;
        }
        outcome
    }

    fn insert_locked(
        state: &mut CacheState,
        max_entries: usize,
        ttl: Duration,
        key: MetadataCacheKey,
        payload: MetadataCachePayload,
        flags: CostFlags,
        producing_root: Option<ProducingRoot>,
    ) -> bool {
        let now = Instant::now();
        let Some((key, payload, size)) = Self::admit_locked(state, max_entries, key, payload)
        else {
            return false;
        };
        Self::make_room_locked(state, max_entries, size);
        state.entries.insert(
            key,
            Entry {
                payload: Arc::new(payload),
                producing_root,
                inserted_at: now,
                last_accessed: now,
                ttl,
                size,
                flags,
                requested_list_fields: InfoFields::empty(),
            },
        );
        state.current_size += size;
        true
    }

    /// Size a row and decide whether the budget admits it, returning the row
    /// with its size for the caller to store, or `None` for an oversized
    /// payload. Drops any prior value for the key *before* the oversized
    /// check, so a refresh that does not fit the budget can't leave the stale
    /// entry behind to be served as a hit until TTL.
    fn admit_locked(
        state: &mut CacheState,
        max_entries: usize,
        key: MetadataCacheKey,
        payload: MetadataCachePayload,
    ) -> Option<(MetadataCacheKey, MetadataCachePayload, usize)> {
        let size = object_info_count(&payload).max(1);
        if let Some(existing) = state.entries.remove(&key) {
            state.current_size = state.current_size.saturating_sub(existing.size);
        }
        if size > max_entries {
            tracing::warn!(
                target: "ovstorage.metadata_cache",
                size,
                budget = max_entries,
                "metadata cache entry exceeds total budget; not caching"
            );
            return None;
        }
        Some((key, payload, size))
    }

    /// Evict LRU entries until `needed` more budget fits (or nothing is left
    /// to evict). One collect-and-sort pass: sort once O(N log N) then drain
    /// from the front, avoiding the O(N²) repeated min-scan. Callers with more
    /// than one row to store sum their sizes and call this once, so the pass —
    /// which walks and clones every key — is paid per batch, not per row.
    fn make_room_locked(state: &mut CacheState, max_entries: usize, needed: usize) {
        if state.current_size + needed <= max_entries || state.entries.is_empty() {
            return;
        }
        #[cfg(test)]
        {
            state.eviction_passes += 1;
        }
        let mut victims: Vec<_> = state
            .entries
            .iter()
            .map(|(k, e)| (e.last_accessed, k.clone()))
            .collect();
        victims.sort_unstable_by_key(|(t, _)| *t);
        for (_, victim) in victims {
            if state.current_size + needed <= max_entries {
                break;
            }
            if let Some(evicted) = state.entries.remove(&victim) {
                state.current_size = state.current_size.saturating_sub(evicted.size);
            }
        }
    }

    /// Drop every row naming the node `address` names.
    ///
    /// `x` and `x/` are one node, so both rows go. A `stat` cached under the
    /// slashless spelling and a `list` cached under the slashed one describe
    /// the same directory; dropping only the spelling the writer used serves
    /// the other from cache after the object changed.
    pub fn invalidate_address(&self, address: &Url) {
        let (bare, slashed) = node_spellings(address);
        let (folded_bare, folded_slashed) = node_spellings(&case_fold_path(address));
        let scope = FenceScope::Node {
            bare,
            slashed,
            folded_bare,
            folded_slashed,
        };
        let mut state = self.state.lock();
        retain_with_size(&mut state, |k, _| !scope.covers(k));
        state.record_invalidation(scope);
    }

    /// Drop rows whose `address` is `prefix` itself or sits under it.
    pub fn invalidate_prefix(&self, prefix: &Url) {
        // `node_address`, matching what the rows are keyed on: userinfo is not
        // part of node identity, so a needle carrying a credential must still
        // reach a row stored without one.
        let scope = FenceScope::Prefix {
            exact: node_address(prefix),
            folded: folded_key_address(prefix),
        };
        let mut state = self.state.lock();
        retain_with_size(&mut state, |k, _| !scope.covers(k));
        state.record_invalidation(scope);
    }

    /// Drop List rows whose key address is `address` itself or a path-prefix
    /// of it (i.e. listings that would have contained `address`).
    pub fn invalidate_lists_containing(&self, address: &Url) {
        let scope = FenceScope::ListsContaining {
            exact: node_address(address),
            folded: folded_key_address(address),
        };
        let mut state = self.state.lock();
        retain_with_size(&mut state, |k, _| !scope.covers(k));
        state.record_invalidation(scope);
    }

    pub fn invalidate_all(&self) {
        let mut state = self.state.lock();
        state.entries.clear();
        state.current_size = 0;
        state.record_invalidation(FenceScope::All);
    }

    /// TTL expiry does not advance the generation: eviction asserts nothing
    /// about the backend, so a fill racing it is no staler than one issued a
    /// moment later.
    pub fn purge_expired(&self) {
        let mut state = self.state.lock();
        retain_with_size(&mut state, |_, e| e.inserted_at.elapsed() < e.ttl);
    }

    pub fn len(&self) -> usize {
        self.state.lock().entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.state.lock().entries.is_empty()
    }

    /// Total ObjectInfo budget currently consumed.
    pub fn current_size(&self) -> usize {
        self.state.lock().current_size
    }

    /// Collect-and-sort eviction passes run so far. See
    /// [`CacheState::eviction_passes`].
    #[cfg(test)]
    fn eviction_passes(&self) -> usize {
        self.state.lock().eviction_passes
    }

    /// Spawn a drain task that applies `events` as invalidations.
    ///
    /// The task holds only a [`std::sync::Weak`] reference, so it never keeps
    /// the cache alive: once the owning `Arc` is dropped the next event (or
    /// the `Drop`-driven `abort`) ends the task.
    pub fn spawn_invalidation_task(self: &Arc<Self>, mut events: mpsc::Receiver<Invalidation>) {
        let weak = Arc::downgrade(self);
        let handle = tokio::spawn(async move {
            while let Some(event) = events.recv().await {
                let Some(cache) = weak.upgrade() else { break };
                cache.apply_invalidation(event);
            }
        });
        self.invalidation_handles.lock().push(handle);
    }

    /// Apply one invalidation event. An object-level `Address` change drops
    /// both the exact address *and* the parent listings that contained it,
    /// mirroring the local mutation path (`invalidate_metadata_for_parent`);
    /// without the `invalidate_lists_containing` call a notification-driven
    /// create/delete would leave parent List pages stale until TTL.
    fn apply_invalidation(&self, event: Invalidation) {
        match event {
            Invalidation::Address(url) => {
                self.invalidate_address(&url);
                self.invalidate_lists_containing(&url);
            }
            Invalidation::Prefix(url) => self.invalidate_prefix(&url),
            Invalidation::All => self.invalidate_all(),
        }
    }

    /// Periodic sweeper so routes without a notification source don't
    /// grow unbounded between `get` calls.
    pub fn spawn_ttl_sweeper(self: &Arc<Self>, interval: Duration) {
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            tracing::debug!(
                target: "ovstorage.metadata_cache",
                "metadata cache TTL sweeper not spawned because no tokio runtime is active"
            );
            return;
        };
        // `tokio::time::interval` panics on a zero period; clamp to 1ms.
        let interval = interval.max(Duration::from_millis(1));
        // Hold only a `Weak`: a strong clone here would keep the cache alive
        // for the process lifetime (the loop never returns on its own), making
        // `Drop`'s `abort` unreachable. Upgrading per tick lets the owning
        // `Arc` reach zero, at which point `Drop` aborts this task.
        let weak = Arc::downgrade(self);
        let join = handle.spawn(async move {
            let mut ticker = tokio::time::interval(interval);
            loop {
                ticker.tick().await;
                let Some(cache) = weak.upgrade() else { break };
                cache.purge_expired();
            }
        });
        self.invalidation_handles.lock().push(join);
    }
}

impl Drop for MetadataCache {
    fn drop(&mut self) {
        for handle in self.invalidation_handles.lock().iter() {
            handle.abort();
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MetadataCacheConfig {
    /// Budget is counted in **ObjectInfos**: a Stat entry charges 1, a
    /// List/ListVersions entry charges one per item. At typical sizes,
    /// 65536 ≈ 32–64 MB of resident memory.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

impl Default for MetadataCacheConfig {
    fn default() -> Self {
        Self {
            max_entries: Some(DEFAULT_MAX_ENTRIES),
            ttl_seconds: Some(DEFAULT_TTL.as_secs()),
        }
    }
}

#[derive(Clone, Debug)]
pub enum Invalidation {
    Address(Url),
    Prefix(Url),
    All,
}

/// External event source that translates out-of-band change notifications
/// into cache invalidations. Hosts with a notification transport that does
/// not flow through a backend's `watch_directory` can implement this and
/// wire the receiver via [`MetadataCache::spawn_invalidation_task`].
#[async_trait::async_trait]
pub trait NotificationDispatcher: Send + Sync {
    async fn start(&self) -> Result<mpsc::Receiver<Invalidation>>;
}

/// No-op dispatcher; the receiver yields `None` immediately.
pub struct DisabledDispatcher;

#[async_trait::async_trait]
impl NotificationDispatcher for DisabledDispatcher {
    async fn start(&self) -> Result<mpsc::Receiver<Invalidation>> {
        let (tx, rx) = mpsc::channel(1);
        drop(tx);
        Ok(rx)
    }
}

/// ObjectInfos chargeable to the cache budget for `payload`. Stat = 1,
/// List = number of items in the page, ListVersions = number of versions.
fn object_info_count(payload: &MetadataCachePayload) -> usize {
    match payload {
        MetadataCachePayload::Stat(_) => 1,
        MetadataCachePayload::List(items) => items.len(),
        MetadataCachePayload::ListVersions(versions) => versions.len(),
    }
}

/// `HashMap::retain` that also keeps `CacheState::current_size` in sync.
fn retain_with_size<F>(state: &mut CacheState, mut keep: F)
where
    F: FnMut(&MetadataCacheKey, &Entry) -> bool,
{
    let mut freed = 0;
    state.entries.retain(|k, e| {
        if keep(k, e) {
            true
        } else {
            freed += e.size;
            false
        }
    });
    state.current_size = state.current_size.saturating_sub(freed);
}

/// True when `addr` names the node `prefix` names, or a descendant of it.
///
/// The same rule `address::is_ancestor_or_self` applies, on the serialized
/// forms these rows are keyed on. It is spelled out here rather than delegated
/// because invalidation scans every row on a mutation, and parsing each one
/// back into a `Url` would put a `Url::parse` per cached entry on the write
/// path.
///
/// **Both operands split at the query first.** Comparing the whole
/// serialization stops the boundary test at the `?`, which loses two cases in
/// opposite directions: a pinned row such as `s3://b/dir?versionId=1` survived
/// a `delete_directory` sweep of `s3://b/dir` — stale metadata for an object
/// that was just destroyed — and a prefix carrying its own query could not
/// strip its path's trailing slash at all, because the serialization does not
/// end in one.
///
/// Node-aware on the path: dropping one trailing `/` from the prefix makes the
/// remainder start with `/` for the slashed spelling of the node itself just as
/// it does for a child, so a prefix written either way covers both spellings.
/// A query on the prefix pins: it must equal the address's own.
fn is_under_prefix(addr: &str, prefix: &str) -> bool {
    let (addr_path, addr_query) = split_query(addr);
    let (prefix_path, prefix_query) = split_query(prefix);
    if prefix_query.is_some() && prefix_query != addr_query {
        return false;
    }
    let prefix_path = prefix_path.strip_suffix('/').unwrap_or(prefix_path);
    match addr_path.strip_prefix(prefix_path) {
        Some(rest) => rest.is_empty() || rest.starts_with('/'),
        None => false,
    }
}

/// [`is_under_prefix`] on the path components alone: both queries are ignored
/// rather than pinning. Deliberately *wider* than the covering predicate — it
/// backs [`FenceScope::may_cover_under`], where a false positive costs one
/// extra compare per row and a false negative resurrects an invalidated row.
fn path_is_under(addr: &str, prefix: &str) -> bool {
    is_under_prefix(split_query(addr).0, split_query(prefix).0)
}

/// Split a serialized address at its query. There is no fragment to consider:
/// canonicalization strips it before an address reaches a cache key.
fn split_query(value: &str) -> (&str, Option<&str>) {
    match value.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (value, None),
    }
}

fn operation_label(kind: MetadataKind) -> &'static str {
    match kind {
        MetadataKind::Stat => "stat",
        MetadataKind::List => "list",
        MetadataKind::ListVersions => "list_versions",
    }
}

/// A cache key's address rendered for a trace field.
///
/// The key stores the address as [`node_address`] produced it, which strips
/// userinfo and **keeps the query** — deliberately, because a version pin
/// selects a different node and so belongs to cache identity. On a
/// query-pinned route the query is also the credential (a SAS `sig`, a signed
/// CDN token), so the trace field is where it has to go rather than the key.
/// `credential_scope` on the same struct is digested for this reason; this
/// closes the sibling field.
///
/// The whole query is dropped, not filtered. `redact::redact_url` scrubs only
/// the provider parameter names it knows, and a signed token can be spelled
/// anything — `hdnts`, `Key-Pair-Id`, `api_key` — so a filter here would close
/// the case that has a name and leave the one that does not. The scheme, host
/// and path identify the row; whether two rows differ by version pin is not
/// worth a credential.
///
/// Public so a caller logging around this cache — the fenced-fill lines in
/// the metadata cache wrapper — renders addresses under the same rule instead
/// of growing a second, weaker one.
///
/// This rule deliberately keeps the path while the byte cache's sweep-failure
/// line renders its prefix origin-only. Both choices weigh the same hazard —
/// a path can spell a secret no structural redactor recognizes — against what
/// the path buys. Here it buys correlation: these lines share their trace
/// target with the hit/miss events, which already print the row's path under
/// this rule, so a fenced fill is matched to the misses around it by address,
/// and printing less would remove the correlation without removing the
/// exposure. The sweep-failure line has no sibling event rendering the same
/// prefix, so for it the path buys nothing and is dropped.
#[must_use]
pub fn redacted_key_address(address: &str) -> String {
    let Ok(mut url) = Url::parse(address) else {
        // No in-repo production caller reaches this: every one of them fills
        // the field from `node_address` or `node_spellings`, which return a
        // parsed `Url`'s serialization. The field is `pub` on a `pub` struct
        // re-exported from `ovstorage`, though, so the set is not closed —
        // hence a rendering rather than an `unreachable!`. It names nothing
        // rather than falling back to the raw string, which is the value this
        // function exists to avoid.
        return format!("<unparseable address, {} bytes>", address.len());
    };
    if url.cannot_be_a_base() {
        // Everything after the scheme is one opaque payload, userinfo
        // included, which no structural redactor can split.
        return format!("<opaque {} address, {} bytes>", url.scheme(), address.len());
    }
    let had_query = url.query().is_some();
    url.set_query(None);
    url.set_fragment(None);
    let _ = url.set_password(None);
    let _ = url.set_username("");
    if had_query {
        format!("{url}?<redacted>")
    } else {
        url.to_string()
    }
}

/// Emit the miss trace event + counter. Called for a plain absence, a
/// TTL-expiry eviction and a live row missing a requested field
/// (`narrower`), so hits and misses are both counted and hit-rate
/// (`hits / (hits + misses)`) is computable.
fn record_miss(key: &MetadataCacheKey, narrower: bool) {
    tracing::event!(
        target: "ovstorage.metadata_cache",
        tracing::Level::DEBUG,
        cache.hit = false,
        cache.narrower = narrower,
        cache.kind = "metadata",
        cache.operation = operation_label(key.kind),
        address = %redacted_key_address(&key.address),
        "metadata cache miss"
    );
    metrics::counter!(
        "ovstorage_metadata_cache_misses_total",
        "kind" => operation_label(key.kind)
    )
    .increment(1);
}

#[cfg(test)]
mod tests {
    use super::*;
    use ovstorage_layer::{ChecksumSet, ObjectKind};

    fn cfg() -> MetadataCacheConfig {
        MetadataCacheConfig {
            max_entries: Some(8),
            ttl_seconds: Some(60),
        }
    }

    fn url(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    fn stub_info() -> ObjectInfo {
        ObjectInfo {
            etag_strength: Default::default(),
            address: url("file:///tmp/x"),
            kind: ObjectKind::File,
            etag: None,
            version: None,
            size: None,
            mtime: None,
            checksums: ChecksumSet::default(),
            effective_permissions: None,
            system_metadata: None,
            user_metadata: None,
            modified_by: None,
            versioned_address: None,
        }
    }

    /// The trace rendering of a cache key's address drops every credential it
    /// could carry, and stays useful for the rows that carry none.
    ///
    /// The key keeps the query on purpose — a version pin selects a different
    /// node — so this rendering is the only thing standing between a
    /// query-pinned route's signature and a DEBUG log written on every cache
    /// hit and every miss. Two of the rows use parameter names that are NOT in
    /// `REDACTED_QUERY_KEYS`, which is the case a filtering redactor gets
    /// wrong and a whole-query drop does not.
    ///
    /// Load-bearing line: the `url.set_query(None)`. Replacing this function's
    /// body with `address.to_string()` turns every secret row red, and
    /// replacing the drop with `redact::redact_url` turns the two unlisted
    /// rows red and leaves the `sig` row green.
    #[test]
    fn a_traced_cache_key_address_carries_no_credential() {
        for (address, secret) in [
            (
                "https://acct.blob.core.windows.net/c/o?sig=SECRET",
                "SECRET",
            ),
            ("https://cdn.example.invalid/a?hdnts=SECRET", "SECRET"),
            ("https://cdn.example.invalid/a?api_key=SECRET", "SECRET"),
            ("https://user:SECRET@origin.invalid/a", "SECRET"),
            ("s3:reader:SECRET@bucket/a", "SECRET"),
        ] {
            let rendered = redacted_key_address(address);
            assert!(
                !rendered.contains(secret),
                "{address} rendered as {rendered}, which carries its credential"
            );
        }
        // And the ordinary case is still legible, or the redaction would have
        // traded a leak for an unusable trace.
        assert_eq!(
            redacted_key_address("s3://bucket/team/report.usd"),
            "s3://bucket/team/report.usd"
        );
        assert_eq!(
            redacted_key_address("s3://bucket/team/report.usd?versionId=7"),
            "s3://bucket/team/report.usd?<redacted>"
        );
    }

    /// `insert_if_current` is the resurrection guard: a fill whose upstream
    /// fetch began before an invalidation covering its key must not re-store
    /// what the invalidation removed. That includes an invalidation that
    /// removed no rows, since the row being raced is by definition not stored
    /// yet — while TTL expiry does not fence, because eviction asserts nothing
    /// about the backend.
    #[test]
    fn an_invalidation_fences_a_fill_that_captured_the_prior_generation() {
        let cache = MetadataCache::new(&cfg());
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///tmp/x").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        let observed = cache.generation();

        // Removes nothing (the cache is empty), and must fence anyway.
        cache.invalidate_prefix(&url("file:///tmp/"));
        assert_eq!(
            cache.insert_if_current(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
                observed,
            ),
            FencedInsert::Fenced,
            "the fill raced a covering invalidation and must be dropped"
        );
        assert!(cache.is_empty(), "and nothing may be stored");

        let observed = cache.generation();
        cache.purge_expired();
        assert_eq!(
            cache.insert_if_current(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
                observed,
            ),
            FencedInsert::Stored,
            "TTL expiry is not an invalidation and must not fence"
        );
        assert!(
            cache.get(&key, CostFlags::default()).hit().is_some(),
            "the unfenced fill is stored"
        );

        // Each explicit invalidation entry point advances the generation.
        for (label, sweep) in [
            (
                "invalidate_address",
                &(|c: &MetadataCache| {
                    c.invalidate_address(&url("file:///tmp/x"));
                }) as &dyn Fn(&MetadataCache),
            ),
            ("invalidate_prefix", &|c: &MetadataCache| {
                c.invalidate_prefix(&url("file:///tmp/"));
            }),
            ("invalidate_lists_containing", &|c: &MetadataCache| {
                c.invalidate_lists_containing(&url("file:///tmp/x"));
            }),
            ("invalidate_all", &|c: &MetadataCache| c.invalidate_all()),
        ] {
            let before = cache.generation();
            sweep(&cache);
            assert_ne!(cache.generation(), before, "{label} must fence");
        }
    }

    /// The fence is scoped to the fill's own key: an invalidation elsewhere
    /// must not drop it.
    ///
    /// Every successful mutation bumps twice (`invalidate_address` +
    /// `invalidate_lists_containing`) and every watch event two or three
    /// times. With a cache-wide fence, a host writing steadily in one
    /// directory while listing another had every one of those fills dropped,
    /// so the cache stopped retaining unrelated rows and every list/stat paid
    /// the backend. The scoped fence replays each intervening invalidation
    /// against the fill's key with the same predicate its removal used.
    #[test]
    fn an_unrelated_invalidation_does_not_fence_a_fill() {
        let cache = MetadataCache::new(&cfg());
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///quiet/x").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        let observed = cache.generation();

        // A busy unrelated directory: the mutation pair, a watch-event triple
        // and a subtree sweep, all while the fill's fetch is "in flight".
        cache.invalidate_address(&url("file:///busy/y"));
        cache.invalidate_lists_containing(&url("file:///busy/y"));
        cache.invalidate_address(&url("file:///busy/z"));
        cache.invalidate_lists_containing(&url("file:///busy/z"));
        cache.invalidate_prefix(&url("file:///busy/z"));
        assert_ne!(cache.generation(), observed, "the counter did move");

        assert_eq!(
            cache.insert_if_current(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
                observed,
            ),
            FencedInsert::Stored,
            "an invalidation that could not have removed this row must not fence it"
        );
        assert!(
            cache.get(&key, CostFlags::default()).hit().is_some(),
            "the unrelated fill is retained"
        );
    }

    /// Each scope fences exactly what its removal covers, in both directions
    /// `is_under_prefix` runs: a prefix sweep reaches fills below it, a
    /// lists-containing drop reaches `List` fills at or ABOVE the changed
    /// address — and only `List` fills, because only `List` rows were removed.
    #[test]
    fn each_fence_scope_covers_exactly_what_its_removal_did() {
        let list_fill = |address: &str| {
            (
                MetadataCacheKey {
                    kind: MetadataKind::List,
                    principal_id: None,
                    case_folded: false,
                    address: url(address).as_str().into(),
                    credential_scope: None,
                    versioned_address: false,
                },
                MetadataCachePayload::List(vec![stub_info()]),
            )
        };
        let stat_fill = |address: &str| {
            (
                MetadataCacheKey {
                    kind: MetadataKind::Stat,
                    principal_id: None,
                    case_folded: false,
                    address: url(address).as_str().into(),
                    credential_scope: None,
                    versioned_address: false,
                },
                MetadataCachePayload::Stat(stub_info()),
            )
        };
        let cases: [((MetadataCacheKey, MetadataCachePayload), _, FencedInsert); 6] = [
            // A change to a child fences the parent's List fill…
            (
                list_fill("file:///d/"),
                &(|c: &MetadataCache| c.invalidate_lists_containing(&url("file:///d/child")))
                    as &dyn Fn(&MetadataCache),
                FencedInsert::Fenced,
            ),
            // …but not a sibling Stat fill the removal never touched.
            (
                stat_fill("file:///d/other"),
                &|c: &MetadataCache| c.invalidate_lists_containing(&url("file:///d/child")),
                FencedInsert::Stored,
            ),
            // Both spellings of the invalidated node fence; a textual sibling
            // does not.
            (
                stat_fill("file:///d/x"),
                &|c: &MetadataCache| c.invalidate_address(&url("file:///d/x/")),
                FencedInsert::Fenced,
            ),
            (
                stat_fill("file:///d/xy"),
                &|c: &MetadataCache| c.invalidate_address(&url("file:///d/x")),
                FencedInsert::Stored,
            ),
            // A prefix sweep reaches a fill under it; invalidate_all reaches
            // everything.
            (
                stat_fill("file:///d/sub/x"),
                &|c: &MetadataCache| c.invalidate_prefix(&url("file:///d/")),
                FencedInsert::Fenced,
            ),
            (
                stat_fill("file:///elsewhere/x"),
                &|c: &MetadataCache| c.invalidate_all(),
                FencedInsert::Fenced,
            ),
        ];
        for ((key, payload), sweep, expected) in cases {
            let cache = MetadataCache::new(&cfg());
            let observed = cache.generation();
            sweep(&cache);
            assert_eq!(
                cache.insert_if_current(key.clone(), payload, CostFlags::default(), observed),
                expected,
                "fill of {:?} {} racing the invalidation",
                key.kind,
                key.address,
            );
        }
    }

    /// The log's capacity absorbs a sustained unrelated write burst: a fill
    /// that raced exactly [`FENCE_LOG_CAP`] invalidations still has every one
    /// of them replayed against its key and lands. This is the load shape the
    /// scoped fence exists for — a mutation records two scopes and a watch
    /// event two or three, so the cap covers roughly two thousand intervening
    /// writes over one slow backend round trip.
    #[test]
    fn a_fill_that_filled_the_fence_log_exactly_is_still_scoped() {
        let cache = MetadataCache::new(&cfg());
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///quiet/x").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        let observed = cache.generation();
        for _ in 0..FENCE_LOG_CAP {
            cache.invalidate_address(&url("file:///busy/y"));
        }
        assert_eq!(
            cache.insert_if_current(
                key,
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
                observed,
            ),
            FencedInsert::Stored,
            "every raced invalidation is retained and none covers this key"
        );
    }

    /// The fence log is bounded; a fill that raced more invalidations than it
    /// retains is dropped conservatively, exactly as the cache-wide fence
    /// dropped every raced fill.
    #[test]
    fn a_fill_that_outlived_the_fence_log_is_dropped_conservatively() {
        let cache = MetadataCache::new(&cfg());
        let observed = cache.generation();
        for _ in 0..=FENCE_LOG_CAP {
            cache.invalidate_address(&url("file:///busy/y"));
        }
        assert_eq!(
            cache.insert_if_current(
                MetadataCacheKey {
                    kind: MetadataKind::Stat,
                    principal_id: None,
                    case_folded: false,
                    address: url("file:///quiet/x").as_str().into(),
                    credential_scope: None,
                    versioned_address: false,
                },
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
                observed,
            ),
            FencedInsert::Fenced,
            "an invalidation whose scope fell off the log must be assumed to cover the fill"
        );
    }

    /// One listing page as `store_list` builds it: the directory's `List` row
    /// plus a `Stat` row per file entry.
    fn page(dir: &str, files: &[&str]) -> Vec<(MetadataCacheKey, MetadataCachePayload)> {
        let mut rows = vec![(
            MetadataCacheKey {
                kind: MetadataKind::List,
                principal_id: None,
                case_folded: false,
                address: url(dir).as_str().into(),
                credential_scope: None,
                versioned_address: false,
            },
            MetadataCachePayload::List(vec![stub_info()]),
        )];
        for file in files {
            rows.push((
                MetadataCacheKey {
                    kind: MetadataKind::Stat,
                    principal_id: None,
                    case_folded: false,
                    address: url(file).as_str().into(),
                    credential_scope: None,
                    versioned_address: false,
                },
                MetadataCachePayload::Stat(stub_info()),
            ));
        }
        rows
    }

    /// The page insert stores and drops exactly what per-row
    /// [`MetadataCache::insert_if_current`] does; the window filter is an
    /// optimization, not a semantic. Each case races one page against one
    /// invalidation and checks per-row survival.
    #[test]
    fn a_page_fill_is_fenced_row_for_row_like_the_per_row_insert() {
        type Sweep<'a> = &'a dyn Fn(&MetadataCache);
        let dir = "file:///d/";
        let files = ["file:///d/covered", "file:///d/other"];
        // (sweep, list survives, covered survives, other survives)
        let cases: [(Sweep, bool, bool, bool); 5] = [
            // A whole-cache clear fences the page in one scan.
            (&|c| c.invalidate_all(), false, false, false),
            // A sweep of the directory fences every row.
            (
                &|c| c.invalidate_prefix(&url("file:///d/")),
                false,
                false,
                false,
            ),
            // A node invalidation inside the page fences that row alone.
            (
                &|c| c.invalidate_address(&url("file:///d/covered")),
                true,
                false,
                true,
            ),
            // A change below the directory fences only the `List` row.
            (
                &|c| c.invalidate_lists_containing(&url("file:///d/sub/x")),
                false,
                true,
                true,
            ),
            // A busy unrelated subtree fences nothing.
            (
                &|c| {
                    c.invalidate_address(&url("file:///busy/y"));
                    c.invalidate_lists_containing(&url("file:///busy/y"));
                    c.invalidate_prefix(&url("file:///busy/"));
                },
                true,
                true,
                true,
            ),
        ];
        for (sweep, list_stored, covered_stored, other_stored) in cases {
            let cache = MetadataCache::new(&cfg());
            let observed = cache.generation();
            sweep(&cache);
            let outcome = cache.insert_page_if_current(
                dir,
                page(dir, &files),
                CostFlags::default(),
                observed,
            );
            let expected = [
                (MetadataKind::List, dir, list_stored),
                (MetadataKind::Stat, files[0], covered_stored),
                (MetadataKind::Stat, files[1], other_stored),
            ];
            for (kind, address, stored) in expected {
                let key = MetadataCacheKey {
                    kind,
                    principal_id: None,
                    case_folded: false,
                    address: url(address).as_str().into(),
                    credential_scope: None,
                    versioned_address: false,
                };
                assert_eq!(
                    cache.get(&key, CostFlags::default()).hit().is_some(),
                    stored,
                    "{kind:?} row {address} racing the invalidation"
                );
            }
            assert_eq!(
                outcome.stored,
                list_stored || covered_stored || other_stored
            );
            assert_eq!(
                outcome.fenced,
                !(list_stored && covered_stored && other_stored)
            );
        }
    }

    /// The window filter compares paths, not the covering predicate: a pinned
    /// ancestor sweep fails `covers` against the unpinned directory (the query
    /// must match) while covering a pinned row inside the page, so filtering
    /// on `covers` would resurrect that row.
    #[test]
    fn a_pinned_ancestor_sweep_still_fences_a_pinned_row_in_the_page() {
        let cache = MetadataCache::new(&cfg());
        let dir = "s3://b/d/";
        let pinned = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: ovstorage_layer::node_address(&url("s3://b/d/x?versionId=1")),
            credential_scope: None,
            versioned_address: false,
        };
        let mut rows = page(dir, &["s3://b/d/plain"]);
        rows.push((pinned.clone(), MetadataCachePayload::Stat(stub_info())));
        let observed = cache.generation();
        cache.invalidate_prefix(&url("s3://b?versionId=1"));
        let outcome = cache.insert_page_if_current(dir, rows, CostFlags::default(), observed);
        assert!(outcome.fenced, "the pinned row raced a covering sweep");
        assert!(
            cache.get(&pinned, CostFlags::default()).hit().is_none(),
            "the pinned sweep covers the pinned row and must fence it"
        );
        assert!(
            outcome.stored,
            "the unpinned rows are outside the pinned sweep and land"
        );
    }

    /// A row keyed outside the page's directory takes the unfiltered window:
    /// the filter's soundness argument holds only for keys under `dir`, so
    /// such a row must not slip past a scope the filter discarded.
    #[test]
    fn a_page_row_outside_the_directory_is_still_fenced() {
        let cache = MetadataCache::new(&cfg());
        let dir = "file:///d/";
        let stray = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///elsewhere/x").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        let mut rows = page(dir, &[]);
        rows.push((stray.clone(), MetadataCachePayload::Stat(stub_info())));
        let observed = cache.generation();
        cache.invalidate_address(&url("file:///elsewhere/x"));
        let outcome = cache.insert_page_if_current(dir, rows, CostFlags::default(), observed);
        assert!(outcome.fenced && outcome.stored);
        assert!(
            cache.get(&stray, CostFlags::default()).hit().is_none(),
            "a covering invalidation outside the directory must still fence its row"
        );
    }

    /// The page insert keeps the per-row insert's log-bound semantics: exactly
    /// at the cap every raced scope is replayed, one past it the whole page is
    /// dropped conservatively.
    #[test]
    fn a_page_fill_against_the_fence_log_bound_matches_the_per_row_insert() {
        for (raced, stored) in [(FENCE_LOG_CAP, true), (FENCE_LOG_CAP + 1, false)] {
            let cache = MetadataCache::new(&cfg());
            let observed = cache.generation();
            for _ in 0..raced {
                cache.invalidate_address(&url("file:///busy/y"));
            }
            let outcome = cache.insert_page_if_current(
                "file:///quiet/",
                page("file:///quiet/", &["file:///quiet/x"]),
                CostFlags::default(),
                observed,
            );
            assert_eq!(
                outcome,
                FencedPageInsert {
                    stored,
                    fenced: !stored
                },
                "a page that raced {raced} unrelated invalidations"
            );
            assert_eq!(cache.is_empty(), !stored);
        }
    }

    /// A page landing on a full cache pays for one collect-and-sort eviction
    /// pass, not one per row. The page insert holds the state lock from the
    /// fence check through the last row, so per-row passes — each walking and
    /// cloning every cached key — would stall every concurrent `get`,
    /// invalidation, and fence-generation read for the whole page.
    #[test]
    fn a_page_fill_on_a_full_cache_evicts_in_one_pass() {
        let cache = MetadataCache::new(&cfg());
        for i in 0..cache.max_entries() {
            cache.insert(
                MetadataCacheKey {
                    kind: MetadataKind::Stat,
                    principal_id: None,
                    case_folded: false,
                    address: format!("file:///old/{i}"),
                    credential_scope: None,
                    versioned_address: false,
                },
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
        }
        assert_eq!(cache.current_size(), cache.max_entries());
        assert_eq!(
            cache.eviction_passes(),
            0,
            "filling to the budget evicts nothing"
        );

        let dir = "file:///d/";
        let files: Vec<String> = (0..5).map(|i| format!("file:///d/{i}")).collect();
        let files: Vec<&str> = files.iter().map(String::as_str).collect();
        let observed = cache.generation();
        let outcome =
            cache.insert_page_if_current(dir, page(dir, &files), CostFlags::default(), observed);
        assert_eq!(
            outcome,
            FencedPageInsert {
                stored: true,
                fenced: false
            }
        );
        assert_eq!(
            cache.eviction_passes(),
            1,
            "the whole page must share one eviction pass"
        );
        // Every row of the page landed; the evicted budget came out of the
        // old entries.
        for (key, _) in page(dir, &files) {
            assert!(
                cache.get(&key, CostFlags::default()).hit().is_some(),
                "page row {} must be retained",
                key.address
            );
        }
        assert_eq!(cache.current_size(), cache.max_entries());
    }

    /// A page whose admitted rows together exceed the whole budget keeps its
    /// head — the `List` row and the leading per-file rows — and drops the
    /// tail, leaving `current_size` exactly at the budget. The tail check
    /// hand-maintains the budget the LRU relies on, so a miscount here would
    /// silently corrupt every later eviction decision.
    #[test]
    fn a_page_larger_than_the_whole_budget_keeps_its_head() {
        let cache = MetadataCache::new(&cfg());
        // One `List` row plus 9 stat rows of size 1 each: 10 rows against a
        // budget of 8.
        let files: Vec<String> = (0..9).map(|i| format!("file:///d/{i}")).collect();
        let files: Vec<&str> = files.iter().map(String::as_str).collect();
        let dir = "file:///d/";
        let observed = cache.generation();
        let outcome =
            cache.insert_page_if_current(dir, page(dir, &files), CostFlags::default(), observed);
        assert_eq!(
            outcome,
            FencedPageInsert {
                stored: true,
                fenced: false
            }
        );
        assert_eq!(
            cache.current_size(),
            cache.max_entries(),
            "the budget must hold exactly, or every later eviction miscounts"
        );
        for (i, (key, _)) in page(dir, &files).into_iter().enumerate() {
            assert_eq!(
                cache.get(&key, CostFlags::default()).hit().is_some(),
                i < cache.max_entries(),
                "row {i} ({}) against a budget of {}",
                key.address,
                cache.max_entries()
            );
        }
    }

    /// A page row larger than the whole budget is dropped *after* its prior
    /// value is removed — the same order as `insert_locked` — so a refresh
    /// that no longer fits can't leave the stale entry behind to be served
    /// until TTL, and the rest of the page still lands.
    #[test]
    fn an_oversized_page_row_still_purges_its_stale_prior_value() {
        let cache = MetadataCache::new(&cfg());
        let dir = "file:///d/";
        let list_key = MetadataCacheKey {
            kind: MetadataKind::List,
            principal_id: None,
            case_folded: false,
            address: url(dir).as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            list_key.clone(),
            MetadataCachePayload::List(vec![stub_info(), stub_info()]),
            CostFlags::default(),
        );
        assert!(cache.get(&list_key, CostFlags::default()).hit().is_some());

        // The refreshed listing grew past the whole budget (`max_entries` is
        // 8); the page's stat rows still fit.
        let oversized: Vec<ObjectInfo> = (0..9).map(|_| stub_info()).collect();
        let stats = ["file:///d/a", "file:///d/b"];
        let mut rows = page(dir, &stats);
        rows[0].1 = MetadataCachePayload::List(oversized);
        let observed = cache.generation();
        let outcome = cache.insert_page_if_current(dir, rows, CostFlags::default(), observed);
        assert_eq!(
            outcome,
            FencedPageInsert {
                stored: true,
                fenced: false
            }
        );
        assert!(
            cache.get(&list_key, CostFlags::default()).hit().is_none(),
            "the stale listing must not survive its oversized refresh"
        );
        for (key, _) in page(dir, &stats).into_iter().skip(1) {
            assert!(
                cache.get(&key, CostFlags::default()).hit().is_some(),
                "stat row {} must land despite the oversized sibling",
                key.address
            );
        }
        assert_eq!(
            cache.current_size(),
            stats.len(),
            "only the stat rows are charged to the budget"
        );
    }

    /// `insert` reports whether it RETAINED the payload.
    ///
    /// Callers register side state keyed on "this address is cached" — the
    /// metadata wrapper registers a scoped-watch candidate for a listing's
    /// prefix — and an oversized payload is dropped here after the prior value
    /// has already been removed. Without an answer, such a caller registers for
    /// an entry that does not exist.
    #[test]
    fn insert_reports_whether_it_retained_the_payload() {
        let cache = MetadataCache::new(&cfg());
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: "file:/tmp/x".into(),
            credential_scope: None,
            versioned_address: false,
        };
        assert!(
            cache.insert(
                key,
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default()
            ),
            "a payload that fits is retained and says so"
        );

        // A page larger than the whole budget (`max_entries` is 8) is dropped.
        let big = MetadataCacheKey {
            kind: MetadataKind::List,
            principal_id: None,
            case_folded: false,
            address: "file:/tmp/dir/".into(),
            credential_scope: None,
            versioned_address: false,
        };
        let page: Vec<ObjectInfo> = (0..64).map(|_| stub_info()).collect();
        assert!(
            !cache.insert(
                big.clone(),
                MetadataCachePayload::List(page),
                CostFlags::default()
            ),
            "a payload over the whole budget is dropped, and says so"
        );
        assert!(
            cache.get(&big, CostFlags::default()).hit().is_none(),
            "and really is absent, so a caller that registered on it would be \
             registering for nothing"
        );
    }

    #[test]
    fn cache_round_trips_stat_payload() {
        let cache = MetadataCache::new(&cfg());
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: "file:/tmp/x".into(),
            credential_scope: None,
            versioned_address: false,
        };
        assert!(cache.get(&key, CostFlags::default()).hit().is_none());
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        assert!(matches!(
            cache.get(&key, CostFlags::default()).hit(),
            Some(MetadataCachePayload::Stat(_))
        ));
    }

    #[test]
    fn invalidate_address_removes_matching_keys() {
        let cache = MetadataCache::new(&cfg());
        let target = url("file:///tmp/x");
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: target.as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        cache.invalidate_address(&target);
        assert!(cache.get(&key, CostFlags::default()).hit().is_none());
    }

    /// Both spellings of one node are one node, so a write to either drops
    /// both rows.
    ///
    /// A `stat` cached under `file:///tmp/docs` and a `list` cached under
    /// `file:///tmp/docs/` describe the same directory. Invalidating on the
    /// serialized string drops whichever spelling the writer happened to use
    /// and serves the other from cache afterwards — stale metadata for an
    /// object that was just changed.
    #[test]
    fn invalidate_address_removes_both_spellings_of_one_node() {
        for written in ["file:///tmp/docs", "file:///tmp/docs/"] {
            let cache = MetadataCache::new(&cfg());
            let bare = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: url("file:///tmp/docs").as_str().into(),
                credential_scope: None,
                versioned_address: false,
            };
            let slashed = MetadataCacheKey {
                kind: MetadataKind::List,
                principal_id: None,
                case_folded: false,
                address: url("file:///tmp/docs/").as_str().into(),
                credential_scope: None,
                versioned_address: false,
            };
            // A sibling whose name merely starts with the node's: the two
            // spellings must not become a substring match.
            let sibling = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: url("file:///tmp/docsx").as_str().into(),
                credential_scope: None,
                versioned_address: false,
            };
            cache.insert(
                bare.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.insert(
                slashed.clone(),
                MetadataCachePayload::List(vec![stub_info()]),
                CostFlags::default(),
            );
            cache.insert(
                sibling.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );

            cache.invalidate_address(&url(written));

            assert!(
                cache.get(&bare, CostFlags::default()).hit().is_none(),
                "a write spelled {written} must drop the slashless row"
            );
            assert!(
                cache.get(&slashed, CostFlags::default()).hit().is_none(),
                "a write spelled {written} must drop the slashed row"
            );
            assert!(
                cache.get(&sibling, CostFlags::default()).hit().is_some(),
                "a write spelled {written} must not reach a sibling node"
            );
        }
    }

    /// A pinned row is inside the directory it pins, so a sweep reaches it.
    ///
    /// Comparing whole serializations stopped the boundary test at the `?`, so
    /// `s3://b/dir?versionId=1` survived a `delete_directory` of `s3://b/dir`
    /// and served metadata for an object that had just been destroyed. It is
    /// cacheable: a slashless path is not a directory form, so `stat` caches
    /// it.
    #[test]
    fn a_prefix_sweep_reaches_a_pinned_row_under_it() {
        for prefix in ["s3://b/dir", "s3://b/dir/"] {
            let cache = MetadataCache::new(&cfg());
            let pinned = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: ovstorage_layer::node_address(&url("s3://b/dir?versionId=1")),
                credential_scope: None,
                versioned_address: false,
            };
            let sibling = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: ovstorage_layer::node_address(&url("s3://b/dirx?versionId=1")),
                credential_scope: None,
                versioned_address: false,
            };
            cache.insert(
                pinned.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.insert(
                sibling.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.invalidate_prefix(&url(prefix));
            assert!(
                cache.get(&pinned, CostFlags::default()).hit().is_none(),
                "a sweep of {prefix} must reach the pinned row under it"
            );
            assert!(
                cache.get(&sibling, CostFlags::default()).hit().is_some(),
                "a sweep of {prefix} must not reach a textual sibling"
            );
        }
    }

    /// A qualified listing is swept only by a change in the same
    /// qualification.
    ///
    /// A prefix carrying its own query could not strip its path's trailing
    /// slash at all — the serialization ends in the query, not in the slash —
    /// so it matched nothing whatsoever. It now matches, and the pin then
    /// decides: a change to the live object does not disturb a listing of a
    /// snapshot, because it did not change what that snapshot contains.
    #[test]
    fn a_qualified_listing_is_swept_by_a_change_in_the_same_qualification() {
        for (changed, swept) in [
            ("s3://b/d/child?snapshot=7", true),
            ("s3://b/d/child", false),
            ("s3://b/other/child?snapshot=7", false),
        ] {
            let cache = MetadataCache::new(&cfg());
            let list_key = MetadataCacheKey {
                kind: MetadataKind::List,
                principal_id: None,
                case_folded: false,
                address: ovstorage_layer::node_address(&url("s3://b/d/?snapshot=7")),
                credential_scope: None,
                versioned_address: false,
            };
            cache.insert(
                list_key.clone(),
                MetadataCachePayload::List(vec![stub_info()]),
                CostFlags::default(),
            );
            cache.invalidate_lists_containing(&url(changed));
            assert_eq!(
                cache.get(&list_key, CostFlags::default()).hit().is_none(),
                swept,
                "a change at {changed} against a listing of s3://b/d/?snapshot=7"
            );
        }
    }

    /// A pin narrows: a differently-pinned prefix is a different scope.
    #[test]
    fn a_prefix_pinned_to_one_version_does_not_sweep_another() {
        let cache = MetadataCache::new(&cfg());
        let other = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: ovstorage_layer::node_address(&url("s3://b/dir/x?versionId=2")),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            other.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        cache.invalidate_prefix(&url("s3://b/dir/?versionId=1"));
        assert!(cache.get(&other, CostFlags::default()).hit().is_some());
    }

    /// A credential IS part of what a response means, even though it is not
    /// part of what an address names.
    ///
    /// `plugin-http` hands the dispatch URL whole to `reqwest`, which turns
    /// `user:pass` in the authority into an `Authorization: Basic` header — so
    /// the origin answers one credential with `200` and another with `403`.
    /// `principal_id` cannot tell them apart: it comes only from the request
    /// extension and is `None` for every direct-library caller. Folding the
    /// credential into the address field would let one caller's `stat` — and
    /// one caller's whole `list` page — be served to another who was never
    /// authenticated for it.
    #[test]
    fn two_credentials_do_not_share_one_row() {
        let cache = MetadataCache::new(&cfg());
        let alice = url("https://alice:pw@origin/private/x");
        let mallory = url("https://mallory:wrong@origin/private/x");
        let anonymous = url("https://origin/private/x");

        let key_for = |address: &Url| MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            credential_scope: credential_scope(address),
            versioned_address: false,
            address: ovstorage_layer::node_address(address),
        };

        cache.insert(
            key_for(&alice),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        assert!(
            cache
                .get(&key_for(&alice), CostFlags::default())
                .hit()
                .is_some(),
            "control: the caller who filled the row reads it back"
        );
        assert!(
            cache
                .get(&key_for(&mallory), CostFlags::default())
                .hit()
                .is_none(),
            "a different credential must not read another's cached metadata"
        );
        assert!(
            cache
                .get(&key_for(&anonymous), CostFlags::default())
                .hit()
                .is_none(),
            "an unauthenticated caller must not read a credentialed row"
        );

        // Invalidation still reaches it: the address field carries no
        // credential, so a needle written without one matches.
        cache.invalidate_address(&anonymous);
        assert!(
            cache
                .get(&key_for(&alice), CostFlags::default())
                .hit()
                .is_none()
        );
    }

    /// A credential in an address is not part of what it names.
    ///
    /// Userinfo is carried through and never consulted for identity, so two
    /// addresses differing only in it are one node. Keying rows on the raw
    /// serialization split that node into one row per credential and left an
    /// invalidation written without one reaching none of them — stale metadata
    /// served for an object that had just been deleted.
    #[test]
    fn invalidation_reaches_a_row_regardless_of_the_credential_in_the_address() {
        for (stored, invalidated) in [
            ("gs://alice@bucket/dir/x", "gs://bucket/dir/x"),
            ("gs://bucket/dir/x", "gs://alice@bucket/dir/x"),
            ("gs://alice@bucket/dir/x", "gs://bob@bucket/dir/x"),
        ] {
            let cache = MetadataCache::new(&cfg());
            let key = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: ovstorage_layer::node_address(&url(stored)),
                credential_scope: None,
                versioned_address: false,
            };
            cache.insert(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.invalidate_address(&url(invalidated));
            assert!(
                cache.get(&key, CostFlags::default()).hit().is_none(),
                "a row stored for {stored} must be dropped by an invalidation of {invalidated}"
            );

            let cache = MetadataCache::new(&cfg());
            cache.insert(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.invalidate_prefix(&url(invalidated));
            assert!(
                cache.get(&key, CostFlags::default()).hit().is_none(),
                "a row stored for {stored} must be swept by a prefix of {invalidated}"
            );
        }
    }

    /// A prefix covers the node it names under either spelling.
    ///
    /// `invalidate_prefix(file:///tmp/docs/)` is how a `delete_directory`
    /// clears its subtree. Rows cached under the slashless spelling of the
    /// directory itself are inside that subtree and must go with it.
    #[test]
    fn invalidate_prefix_covers_the_node_it_names_under_either_spelling() {
        for written in ["file:///tmp/docs", "file:///tmp/docs/"] {
            let cache = MetadataCache::new(&cfg());
            let bare = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: url("file:///tmp/docs").as_str().into(),
                credential_scope: None,
                versioned_address: false,
            };
            let child = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: url("file:///tmp/docs/a").as_str().into(),
                credential_scope: None,
                versioned_address: false,
            };
            let sibling = MetadataCacheKey {
                kind: MetadataKind::Stat,
                principal_id: None,
                case_folded: false,
                address: url("file:///tmp/docsx").as_str().into(),
                credential_scope: None,
                versioned_address: false,
            };
            cache.insert(
                bare.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.insert(
                child.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            cache.insert(
                sibling.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );

            cache.invalidate_prefix(&url(written));

            assert!(
                cache.get(&bare, CostFlags::default()).hit().is_none(),
                "prefix spelled {written} must cover the node itself"
            );
            assert!(
                cache.get(&child, CostFlags::default()).hit().is_none(),
                "prefix spelled {written} must cover a child"
            );
            assert!(
                cache.get(&sibling, CostFlags::default()).hit().is_some(),
                "prefix spelled {written} must not cover a textual sibling"
            );
        }
    }

    #[test]
    fn invalidate_prefix_removes_subtree() {
        let cache = MetadataCache::new(&cfg());
        let prefix = url("file:///tmp/");
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: prefix.join("x").unwrap().as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        let other = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///other/y").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        cache.insert(
            other.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        cache.invalidate_prefix(&prefix);
        assert!(cache.get(&key, CostFlags::default()).hit().is_none());
        assert!(cache.get(&other, CostFlags::default()).hit().is_some());
    }

    #[test]
    fn ttl_expiry_returns_none() {
        let cache = MetadataCache::new(&MetadataCacheConfig {
            max_entries: Some(8),
            ttl_seconds: Some(0),
        });
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: "file:/tmp/x".into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        assert!(cache.get(&key, CostFlags::default()).hit().is_none());
    }

    #[tokio::test]
    async fn invalidation_channel_drives_address_invalidate() {
        let cache = Arc::new(MetadataCache::new(&cfg()));
        let (tx, rx) = mpsc::channel(4);
        cache.spawn_invalidation_task(rx);
        let target = url("file:///tmp/x");
        let key = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: target.as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        tx.send(Invalidation::Address(target.clone()))
            .await
            .unwrap();
        for _ in 0..50 {
            if cache.get(&key, CostFlags::default()).hit().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("invalidation task did not invalidate the entry within 500ms");
    }

    fn stat_key(address: &str) -> MetadataCacheKey {
        MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: address.into(),
            credential_scope: None,
            versioned_address: false,
        }
    }

    fn case_key(kind: MetadataKind, address: &str, case_folded: bool) -> MetadataCacheKey {
        let address = url(address);
        MetadataCacheKey {
            kind,
            principal_id: None,
            address: if case_folded {
                if kind == MetadataKind::List {
                    folded_list_key_address(&address)
                } else {
                    folded_key_address(&address)
                }
            } else {
                node_address(&address)
            },
            case_folded,
            credential_scope: credential_scope(&address),
            versioned_address: false,
        }
    }

    #[test]
    fn producing_root_tracks_replacements_and_legacy_inserts_clear_it() {
        let cache = MetadataCache::new(&cfg());
        let key = case_key(MetadataKind::Stat, "test:///root/x", true);
        let parent = Arc::new(url("test:///Root/"));
        let nested = Arc::new(url("test:///root/x"));
        let mut info = stub_info();
        info.size = Some(1);
        assert_eq!(
            cache.insert_if_current_with_root(
                key.clone(),
                MetadataCachePayload::Stat(info.clone()),
                CostFlags::default(),
                cache.generation(),
                Some(parent.clone()),
            ),
            FencedInsert::Stored
        );
        let snapshot = cache.get_with_root(&key, CostFlags::default());
        info.size = Some(2);
        assert_eq!(
            cache.insert_if_current_with_root(
                key.clone(),
                MetadataCachePayload::Stat(info.clone()),
                CostFlags::default(),
                cache.generation(),
                Some(nested.clone()),
            ),
            FencedInsert::Stored
        );
        for ((lookup, root), expected_size, expected_root) in [
            (snapshot, 1, parent),
            (
                cache.get_with_root(&key, CostFlags::default()),
                2,
                nested.clone(),
            ),
        ] {
            let MetadataLookup::Hit(MetadataCachePayload::Stat(info)) = lookup else {
                panic!("expected stat hit");
            };
            assert_eq!(info.size, Some(expected_size));
            assert_eq!(root, Some(expected_root));
        }
        let (lookup, root) = cache.get_with_root(&key, FULL);
        assert!(matches!(lookup, MetadataLookup::Narrower { .. }));
        assert_eq!(root, Some(nested));

        assert!(cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(info),
            CostFlags::default()
        ));
        let (lookup, root) = cache.get_with_root(&key, CostFlags::default());
        assert!(matches!(lookup, MetadataLookup::Hit(_)));
        assert!(root.is_none(), "legacy inserts have no producing root");
    }

    #[test]
    fn producing_root_is_shared_by_list_page_and_derived_stats() {
        let cache = MetadataCache::new(&cfg());
        let list_key = case_key(MetadataKind::List, "test:///Root/", true);
        let stat_key = case_key(MetadataKind::Stat, "test:///Root/x", true);
        let root = Arc::new(url("test:///Root/"));
        let info = stub_info();
        let outcome = cache.insert_page_if_current_with_root(
            &list_key.address,
            vec![
                (
                    list_key.clone(),
                    MetadataCachePayload::List(vec![info.clone()]),
                ),
                (stat_key.clone(), MetadataCachePayload::Stat(info)),
            ],
            CostFlags::default(),
            cache.generation(),
            Some(root.clone()),
        );
        assert_eq!(
            outcome,
            FencedPageInsert {
                stored: true,
                fenced: false
            }
        );
        for key in [list_key, stat_key] {
            let (lookup, producing_root) = cache.get_with_root(&key, CostFlags::default());
            assert!(matches!(lookup, MetadataLookup::Hit(_)));
            assert!(Arc::ptr_eq(&producing_root.unwrap(), &root));
        }
    }

    #[test]
    fn producing_root_and_payload_are_fenced_together() {
        let cache = MetadataCache::new(&cfg());
        let key = case_key(MetadataKind::Stat, "test:///root/x", true);
        let observed = cache.generation();
        cache.invalidate_prefix(&url("test:///Root/"));
        let fresh_root = Arc::new(url("test:///root/x"));
        let mut fresh_info = stub_info();
        fresh_info.size = Some(2);
        assert_eq!(
            cache.insert_if_current_with_root(
                key.clone(),
                MetadataCachePayload::Stat(fresh_info),
                CostFlags::default(),
                cache.generation(),
                Some(fresh_root.clone()),
            ),
            FencedInsert::Stored
        );
        assert_eq!(
            cache.insert_if_current_with_root(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
                observed,
                Some(Arc::new(url("test:///Root/"))),
            ),
            FencedInsert::Fenced
        );
        let (lookup, root) = cache.get_with_root(&key, CostFlags::default());
        let MetadataLookup::Hit(MetadataCachePayload::Stat(info)) = lookup else {
            panic!("expected fresh stat hit");
        };
        assert_eq!(info.size, Some(2));
        assert_eq!(root, Some(fresh_root));
        cache.invalidate_address(&url("test:///ROOT/X"));
        let (lookup, root) = cache.get_with_root(&key, CostFlags::default());
        assert!(matches!(lookup, MetadataLookup::Miss));
        assert!(root.is_none());
    }

    #[test]
    fn case_folded_key_helpers_preserve_query_and_caller_spelling() {
        let address = url("https://user:pw@host/Dir/X?Version=A");
        assert_eq!(folded_key_address(&address), "https://host/dir/x?Version=A");
        assert_eq!(
            folded_list_key_address(&address),
            "https://host/dir/x/?Version=A"
        );
        assert_eq!(address.as_str(), "https://user:pw@host/Dir/X?Version=A");
        assert_eq!(
            folded_key_address(&url("file:///C:/X")),
            folded_key_address(&url("file:///c:/x"))
        );
        assert_eq!(
            folded_list_key_address(&url("file:///C:/Dir/")),
            folded_list_key_address(&url("file:///c:/dir"))
        );
    }

    #[test]
    fn case_folded_marker_separates_get_probes() {
        for stored_folded in [false, true] {
            let cache = MetadataCache::new(&cfg());
            let key = case_key(MetadataKind::Stat, "file:///c:/x", stored_folded);
            let other = MetadataCacheKey {
                case_folded: !stored_folded,
                ..key.clone()
            };
            cache.insert(
                key.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            assert!(cache.get(&key, CostFlags::default()).hit().is_some());
            assert!(cache.get(&other, CostFlags::default()).hit().is_none());
            cache.insert(
                other.clone(),
                MetadataCachePayload::Stat(stub_info()),
                CostFlags::default(),
            );
            assert_eq!(cache.current_size(), 2);
            assert!(cache.get(&key, CostFlags::default()).hit().is_some());
            assert!(cache.get(&other, CostFlags::default()).hit().is_some());
        }
    }

    #[test]
    fn case_folded_node_and_prefix_invalidations_keep_exact_rows_isolated() {
        for (invalidate, upper, lower) in [
            (
                MetadataCache::invalidate_address as fn(&MetadataCache, &Url),
                "file:///C:/x",
                "file:///c:/x",
            ),
            (
                MetadataCache::invalidate_address,
                "file:///C:/x/",
                "file:///c:/x/",
            ),
            (
                MetadataCache::invalidate_prefix,
                "file:///C:/",
                "file:///c:/",
            ),
        ] {
            for (needle, upper_removed) in [(upper, true), (lower, false)] {
                let cache = MetadataCache::new(&cfg());
                let keys = [
                    (case_key(MetadataKind::Stat, "file:///c:/x", true), true),
                    (
                        case_key(MetadataKind::Stat, "file:///c:/x", false),
                        !upper_removed,
                    ),
                    (
                        case_key(MetadataKind::Stat, "file:///C:/x", false),
                        upper_removed,
                    ),
                ];
                for (key, _) in &keys {
                    cache.insert(
                        key.clone(),
                        MetadataCachePayload::Stat(stub_info()),
                        CostFlags::default(),
                    );
                }
                invalidate(&cache, &url(needle));
                for (key, removed) in keys {
                    assert_eq!(
                        cache.get(&key, CostFlags::default()).hit().is_none(),
                        removed,
                        "needle {needle}, key {key:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn case_folded_list_invalidation_keeps_exact_rows_isolated() {
        let cache = MetadataCache::new(&cfg());
        let keys = [
            (case_key(MetadataKind::List, "file:///c:/dir/", true), true),
            (
                case_key(MetadataKind::List, "file:///c:/dir/", false),
                false,
            ),
            (case_key(MetadataKind::List, "file:///C:/Dir/", false), true),
            (
                case_key(MetadataKind::List, "file:///c:/directory/", true),
                false,
            ),
        ];
        for (key, _) in &keys {
            cache.insert(
                key.clone(),
                MetadataCachePayload::List(vec![stub_info()]),
                CostFlags::default(),
            );
        }
        cache.invalidate_lists_containing(&url("file:///C:/Dir/x"));
        for (key, removed) in keys {
            assert_eq!(
                cache.get(&key, CostFlags::default()).hit().is_none(),
                removed,
                "key {key:?}"
            );
        }
    }

    #[test]
    fn case_folded_fill_is_fenced_by_uppercase_invalidation() {
        for invalidate in [
            MetadataCache::invalidate_address as fn(&MetadataCache, &Url),
            MetadataCache::invalidate_prefix,
            MetadataCache::invalidate_lists_containing,
        ] {
            for case_folded in [false, true] {
                let cache = MetadataCache::new(&cfg());
                let key = case_key(MetadataKind::List, "file:///c:/dir/", case_folded);
                let observed = cache.generation();
                invalidate(&cache, &url("file:///C:/Dir/"));
                let outcome = cache.insert_if_current(
                    key.clone(),
                    MetadataCachePayload::List(vec![stub_info()]),
                    CostFlags::default(),
                    observed,
                );
                assert_eq!(
                    outcome,
                    if case_folded {
                        FencedInsert::Fenced
                    } else {
                        FencedInsert::Stored
                    }
                );
                assert_eq!(
                    cache.get(&key, CostFlags::default()).hit().is_none(),
                    case_folded
                );
            }
        }
    }

    #[test]
    fn case_folded_page_prefilter_retains_uppercase_invalidations() {
        for (invalidate, needle, list_fenced, stat_fenced) in [
            (
                MetadataCache::invalidate_prefix as fn(&MetadataCache, &Url),
                "file:///C:/",
                true,
                true,
            ),
            (
                MetadataCache::invalidate_address,
                "file:///C:/Dir/X",
                false,
                true,
            ),
            (
                MetadataCache::invalidate_lists_containing,
                "file:///C:/Dir/X",
                true,
                false,
            ),
        ] {
            let cache = MetadataCache::new(&cfg());
            let dir = folded_list_key_address(&url("file:///C:/Dir"));
            let mut rows = Vec::new();
            let mut expected = Vec::new();
            for case_folded in [false, true] {
                for (kind, address, payload, fenced) in [
                    (
                        MetadataKind::List,
                        dir.as_str(),
                        MetadataCachePayload::List(vec![stub_info()]),
                        list_fenced,
                    ),
                    (
                        MetadataKind::Stat,
                        "file:///c:/dir/x",
                        MetadataCachePayload::Stat(stub_info()),
                        stat_fenced,
                    ),
                ] {
                    let key = case_key(kind, address, case_folded);
                    expected.push((key.clone(), case_folded && fenced));
                    rows.push((key, payload));
                }
            }
            let observed = cache.generation();
            invalidate(&cache, &url(needle));
            let outcome = cache.insert_page_if_current(&dir, rows, CostFlags::default(), observed);
            assert!(outcome.fenced);
            assert!(outcome.stored, "exact rows must survive the folded match");
            for (key, fenced) in expected {
                assert_eq!(
                    cache.get(&key, CostFlags::default()).hit().is_none(),
                    fenced,
                    "needle {needle}, key {key:?}"
                );
            }
        }
    }

    const FULL: CostFlags = CostFlags {
        fields: InfoFields::all(),
    };

    #[test]
    fn cost_flags_cover_when_every_requested_field_is_stored() {
        let none = CostFlags::default();
        assert!(none.covers(none));
        assert!(FULL.covers(none));
        assert!(FULL.covers(FULL));
        assert!(!none.covers(FULL));
        assert_eq!(FULL.union(none), FULL);
        assert_eq!(none.union(FULL), FULL);
        assert_eq!(none.union(none), none);
        assert!(none.is_empty());
        assert!(!FULL.is_empty());
    }

    #[test]
    fn widening_stat_combines_fields_and_preserves_versioned_address() {
        let list = ListOptions {
            fields: InfoFields::SIZE | InfoFields::MTIME,
            ..ListOptions::default()
        };
        let held = CostFlags::from(&list);
        for versioned_address in [false, true] {
            let mut options = StatOptions {
                fields: InfoFields::ETAG,
                versioned_address,
            };
            let expected = InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG;
            assert_eq!(held.union(CostFlags::from(&options)).fields, expected);
            held.widen_stat(&mut options);
            assert_eq!(options.fields, expected);
            assert_eq!(options.versioned_address, versioned_address);
        }
    }

    #[test]
    fn a_row_serves_every_request_its_fields_cover() {
        let cache = MetadataCache::new(&cfg());
        let key = stat_key("file:///d/x");
        let held = InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG;
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags { fields: held },
        );
        for fields in [InfoFields::empty(), InfoFields::ETAG, held] {
            assert!(
                matches!(
                    cache.get(&key, CostFlags { fields }),
                    MetadataLookup::Hit(_)
                ),
                "a row holding {held:?} must answer {fields:?}"
            );
        }
        for fields in [InfoFields::VERSION, held | InfoFields::VERSION] {
            assert!(matches!(
                cache.get(&key, CostFlags { fields }),
                MetadataLookup::Narrower { stored } if stored.fields == held
            ));
        }
    }

    #[test]
    fn a_row_holding_no_fields_reports_an_empty_set() {
        let cache = MetadataCache::new(&cfg());
        let key = stat_key("file:///d/x");
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        assert!(matches!(
            cache.get(&key, FULL),
            MetadataLookup::Narrower { stored } if stored.is_empty()
        ));
        assert!(matches!(
            cache.get(&key, CostFlags::default()),
            MetadataLookup::Hit(_)
        ));
        assert!(matches!(
            cache.get(&stat_key("file:///d/absent"), CostFlags::default()),
            MetadataLookup::Miss
        ));
    }

    #[test]
    fn a_refresh_replaces_the_row_and_its_held_fields() {
        let cache = MetadataCache::new(&cfg());
        let key = stat_key("file:///d/x");
        cache.insert(key.clone(), MetadataCachePayload::Stat(stub_info()), FULL);
        let mut fresher = stub_info();
        fresher.size = Some(9);
        cache.insert(
            key.clone(),
            MetadataCachePayload::Stat(fresher),
            CostFlags::default(),
        );
        // Freshness wins over width: the narrower refresh is the row now.
        assert!(matches!(
            cache.get(&key, FULL),
            MetadataLookup::Narrower { stored } if stored.is_empty()
        ));
        let Some(MetadataCachePayload::Stat(info)) = cache.get(&key, CostFlags::default()).hit()
        else {
            panic!("the refreshed row must answer a default request");
        };
        assert_eq!(info.size, Some(9));
        assert_eq!(cache.current_size(), 1);
    }

    #[test]
    fn a_flagged_and_an_unflagged_row_for_one_address_coexist() {
        let cache = MetadataCache::new(&cfg());
        let head = stat_key("file:///tmp/x");
        let pinned = MetadataCacheKey {
            versioned_address: true,
            ..head.clone()
        };
        let insert = |key: &MetadataCacheKey, size| {
            let info = ObjectInfo {
                size: Some(size),
                ..stub_info()
            };
            cache.insert(key.clone(), MetadataCachePayload::Stat(info), FULL);
        };
        let size = |key: &MetadataCacheKey| {
            let MetadataLookup::Hit(MetadataCachePayload::Stat(info)) =
                cache.get(key, CostFlags::default())
            else {
                panic!("expected a stat hit for {key:?}");
            };
            info.size
        };

        insert(&pinned, 7);
        assert!(matches!(
            cache.get(&head, CostFlags::default()),
            MetadataLookup::Miss
        ));
        insert(&head, 11);
        assert_eq!(size(&head), Some(11));
        assert_eq!(size(&pinned), Some(7));
        assert_eq!(cache.current_size(), 2);

        insert(&head, 13);
        assert_eq!(size(&head), Some(13));
        assert_eq!(size(&pinned), Some(7));
        assert_eq!(cache.current_size(), 2);
    }

    #[test]
    fn invalidation_reaches_both_versioned_address_rows() {
        let cache = MetadataCache::new(&cfg());
        let file = url("file:///tmp/x");
        let parent = url("file:///tmp/");
        let flags = CostFlags::default();
        let stats = [false, true].map(|versioned_address| MetadataCacheKey {
            versioned_address,
            ..stat_key(file.as_str())
        });
        let lists = [false, true].map(|versioned_address| MetadataCacheKey {
            kind: MetadataKind::List,
            versioned_address,
            ..stat_key(parent.as_str())
        });
        let fill = || {
            for key in &stats {
                cache.insert(key.clone(), MetadataCachePayload::Stat(stub_info()), flags);
            }
            for key in &lists {
                cache.insert(
                    key.clone(),
                    MetadataCachePayload::List(vec![stub_info()]),
                    flags,
                );
            }
            assert_eq!(cache.current_size(), 4);
        };

        fill();
        let observed = cache.generation();
        cache.invalidate_address(&file);
        for key in &stats {
            assert!(matches!(cache.get(key, flags), MetadataLookup::Miss));
            assert_eq!(
                cache.insert_if_current(
                    key.clone(),
                    MetadataCachePayload::Stat(stub_info()),
                    flags,
                    observed,
                ),
                FencedInsert::Fenced
            );
        }
        for key in &lists {
            assert!(matches!(cache.get(key, flags), MetadataLookup::Hit(_)));
        }
        cache.invalidate_lists_containing(&file);
        for key in &lists {
            assert!(matches!(cache.get(key, flags), MetadataLookup::Miss));
        }

        fill();
        cache.invalidate_prefix(&parent);
        for key in stats.iter().chain(&lists) {
            assert!(matches!(cache.get(key, flags), MetadataLookup::Miss));
        }
    }

    #[test]
    fn oversized_reinsert_drops_stale_entry() {
        let cache = MetadataCache::new(&MetadataCacheConfig {
            max_entries: Some(2),
            ttl_seconds: Some(60),
        });
        let key = MetadataCacheKey {
            kind: MetadataKind::ListVersions,
            principal_id: None,
            case_folded: false,
            address: "file:///d".into(),
            credential_scope: None,
            versioned_address: false,
        };
        // A small value that fits the budget.
        cache.insert(
            key.clone(),
            MetadataCachePayload::ListVersions(vec![stub_info()]),
            CostFlags::default(),
        );
        assert!(cache.get(&key, CostFlags::default()).hit().is_some());
        // Refresh with a payload larger than the entire budget: it must not be
        // cached, and must not leave the old value behind to be served stale.
        cache.insert(
            key.clone(),
            MetadataCachePayload::ListVersions(vec![stub_info(), stub_info(), stub_info()]),
            CostFlags::default(),
        );
        assert!(
            cache.get(&key, CostFlags::default()).hit().is_none(),
            "stale entry served after oversized refresh"
        );
        assert_eq!(cache.current_size(), 0);
    }

    #[test]
    fn invalidate_prefix_respects_path_boundary() {
        let cache = MetadataCache::new(&cfg());
        let descendant = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///foo/x").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        let sibling = MetadataCacheKey {
            kind: MetadataKind::Stat,
            principal_id: None,
            case_folded: false,
            address: url("file:///foobar").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            descendant.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        cache.insert(
            sibling.clone(),
            MetadataCachePayload::Stat(stub_info()),
            CostFlags::default(),
        );
        cache.invalidate_prefix(&url("file:///foo"));
        assert!(
            cache.get(&descendant, CostFlags::default()).hit().is_none(),
            "descendant of the prefix should be invalidated"
        );
        assert!(
            cache.get(&sibling, CostFlags::default()).hit().is_some(),
            "textual-prefix sibling (file:///foobar) must survive"
        );
    }

    #[tokio::test]
    async fn notification_address_invalidates_parent_list() {
        let cache = Arc::new(MetadataCache::new(&cfg()));
        let (tx, rx) = mpsc::channel(4);
        cache.spawn_invalidation_task(rx);

        let list_key = MetadataCacheKey {
            kind: MetadataKind::List,
            principal_id: None,
            case_folded: false,
            address: url("file:///d/").as_str().into(),
            credential_scope: None,
            versioned_address: false,
        };
        cache.insert(
            list_key.clone(),
            MetadataCachePayload::List(vec![stub_info()]),
            CostFlags::default(),
        );

        // A single-object change under the directory must invalidate the
        // cached listing, not merely an exact-address stat row.
        tx.send(Invalidation::Address(url("file:///d/child")))
            .await
            .unwrap();
        for _ in 0..50 {
            if cache.get(&list_key, CostFlags::default()).hit().is_none() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("parent list not invalidated by notification within 500ms");
    }

    #[tokio::test]
    async fn ttl_sweeper_does_not_pin_cache_alive() {
        let cache = Arc::new(MetadataCache::new(&cfg()));
        cache.spawn_ttl_sweeper(Duration::from_secs(3600));
        let weak = Arc::downgrade(&cache);
        // Let the immediate first tick run; the task then parks on the long
        // interval holding only a Weak.
        tokio::time::sleep(Duration::from_millis(50)).await;
        drop(cache);
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            weak.upgrade().is_none(),
            "ttl sweeper task kept the cache alive (Arc cycle)"
        );
    }
}
