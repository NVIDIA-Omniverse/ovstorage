// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `ByteCacheWrapper` caches object bytes over [`ovstorage_cache::Cache`], composed
//! **above** `RedirectFollowerWrapper` to cache post-redirect bytes. Caches
//! `ReadResult::Bytes` reads + `materialize` (with a lease), write-through for
//! buffered writes, and invalidates on mutating ops. See the
//! [module docs](super) for the cache-scope deferrals (key identity, redirected
//! reads, multi-principal composition).
//! Whole-object reads accept strong or weak nonempty etags, or size plus
//! whole-second mtime only when the etag is absent. Ranges and
//! `if_match` require strong etags. Every fill uses the result's own validator.
//! Roots advertising `RootInfo::reads_in_place` bypass read-family cache work.

mod availability_cache;
mod blocking;

use self::availability_cache::AvailabilityCache;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};

use async_trait::async_trait;
#[cfg(test)]
use ovstorage_cache::CacheOptions;
use ovstorage_cache::{
    ALLOW_NETWORK_FILESYSTEM_KEY, ByteCacheEntry, Cache, CacheConfig, EntryEtag, EntryValidator,
    WHEN_UNUSABLE_KEY, WhenUnusable, state_root_refusal,
};

use crate::layers::{BYTE_CACHE_KIND, descriptor};
use crate::notification_drain::{
    CacheWatchState, CommitRegistrar, GapSweepStream, MANAGED_NOTIFICATION_DRAIN_EXTENSION,
    parse_watch_invalidation,
};
use crate::route_validators::{RouteValidator, RouteValidators};
use crate::*;

use super::{READ_TO_BYTES_EXTENSION, buffer_read_stream, cache_config_field, config_u64, ext};

/// Build an [`ObjectInfo`] with a declared-strong `etag`, or none, for tests.
#[cfg(test)]
fn cached_object_info(address: Url, size: u64, etag: Option<String>) -> ObjectInfo {
    let etag_strength = if etag.as_deref().is_some_and(|e| !e.is_empty()) {
        EtagStrength::Strong
    } else {
        EtagStrength::Unspecified
    };
    ObjectInfo {
        etag_strength,
        address,
        kind: ObjectKind::File,
        etag,
        version: None,
        size: Some(size),
        mtime: None,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// The record of a fill proved by the strong `etag`, without an mtime, for
/// tests that seed content rows.
#[cfg(test)]
fn strong_record(etag: &str) -> EntryValidator {
    EntryValidator {
        etag: Some(EntryEtag::Strong(etag.into())),
        mtime_ns: None,
    }
}

/// A row a key-deriving stat showed to hold an earlier revision than the
/// one the stat describes.
#[derive(Debug)]
struct Contradicted {
    /// The validator key the row is stored under.
    key: String,
    /// The modification time the row's fill recorded, in nanoseconds since
    /// the Unix epoch.
    recorded_mtime_ns: i64,
}

impl Contradicted {
    /// Whether `result`, observed under `key`, reports a modification time
    /// that contradicts the row's record too: the row's body is then not
    /// `result`'s, and a fallback to it under `key` would serve an earlier
    /// revision.
    fn confirmed_by(&self, key: &str, result: &ObjectInfo) -> bool {
        self.key == key
            && result
                .mtime
                .is_some_and(|mtime| observation_contradicts(self.recorded_mtime_ns, mtime))
    }
}

/// The [`ObjectInfo`] a hit on `entry` reports, or why the row cannot serve
/// the hit, which the caller treats as a miss and refills: `Some` when a stat
/// contradicts the row's recorded mtime, `None` for every other refusal.
///
/// `key` is the validator key the lookup selected the row by. The row serves
/// only when it records the validator its fill proved
/// ([`ByteCacheEntry::validator`]) and that validator, with the row's size,
/// derives `key` again. A row that records nothing (written by a build
/// without the columns, or by a write that named no validator) or whose
/// record disagrees with its key cannot say what it holds.
///
/// The info reports the recorded etag and strength, and the recorded mtime.
/// `observed` is the stat that selected `key`, when there was one, and
/// supplies the metadata a stat carries beyond the validator. When it
/// derives the same `key` and reports an mtime:
/// - under a strong etag, the hit reports the stat's mtime. The etag proves
///   the bytes are the ones the stat describes, and a pin taken from that
///   stat compares against its mtime.
/// - under a weak etag or an implicit `size+mtime` key, a recorded mtime
///   the stat's contradicts ([`mtimes_contradict`]) is a miss, and the hit
///   otherwise reports the recorded mtime. Neither key proves the bytes
///   unchanged: a weak etag may survive a rewrite, and an implicit key keeps
///   only the whole second. Reporting the stat's mtime would relabel the
///   recorded bytes as a revision they were not filled from.
fn hit_info(
    address: Url,
    entry: &ByteCacheEntry,
    key: &str,
    observed: Option<&ObjectInfo>,
) -> std::result::Result<ObjectInfo, Option<Contradicted>> {
    let stored = entry.validator.as_ref().ok_or(None)?;
    let (etag, etag_strength) = match &stored.etag {
        Some(EntryEtag::Strong(etag)) => (Some(etag.clone()), EtagStrength::Strong),
        Some(EntryEtag::Weak(etag)) => (Some(etag.clone()), EtagStrength::Weak),
        None => (None, EtagStrength::Unspecified),
    };
    let mtime = match stored.mtime_ns {
        Some(ns) => Some(mtime_from_ns(ns).ok_or(None)?),
        None => None,
    };
    let mut info = ObjectInfo {
        etag_strength,
        address,
        kind: ObjectKind::File,
        etag,
        version: None,
        size: Some(entry.size),
        mtime,
        checksums: ChecksumSet::default(),
        effective_permissions: None,
        system_metadata: observed.and_then(|info| info.system_metadata.clone()),
        user_metadata: observed.and_then(|info| info.user_metadata.clone()),
        modified_by: observed.and_then(|info| info.modified_by.clone()),
        versioned_address: observed.and_then(|info| info.versioned_address.clone()),
    };
    if ProvenValidator::whole(&info).is_none_or(|proof| proof.key != key) {
        return Err(None);
    }
    if let Some(observed_mtime) = observed
        .filter(|observed| ProvenValidator::whole(observed).is_some_and(|proof| proof.key == key))
        .and_then(|observed| observed.mtime)
    {
        if etag_strength == EtagStrength::Strong {
            info.mtime = Some(observed_mtime);
        } else if let Some(recorded) = stored.mtime_ns
            && observation_contradicts(recorded, observed_mtime)
        {
            return Err(Some(Contradicted {
                key: key.to_owned(),
                recorded_mtime_ns: recorded,
            }));
        }
    }
    Ok(info)
}

/// Whether an observed modification time contradicts a recorded one, in
/// nanoseconds since the Unix epoch. An observed time outside what an `i64`
/// of nanoseconds holds contradicts every recorded one.
fn observation_contradicts(recorded: i64, observed: std::time::SystemTime) -> bool {
    mtime_ns(observed).is_none_or(|observed| mtimes_contradict(recorded, observed))
}

/// Whether two modification times of one object, in nanoseconds since the
/// Unix epoch, name different revisions: different whole seconds, or
/// different sub-second parts where both carry one. A whole-second value
/// carries no sub-second information, so it contradicts nothing within its
/// second: a redirected HTTP read reports `Last-Modified` in whole seconds
/// beside a stat that reports milliseconds for the same revision.
fn mtimes_contradict(recorded: i64, observed: i64) -> bool {
    const SECOND: i64 = 1_000_000_000;
    let (recorded_second, recorded_fraction) =
        (recorded.div_euclid(SECOND), recorded.rem_euclid(SECOND));
    let (observed_second, observed_fraction) =
        (observed.div_euclid(SECOND), observed.rem_euclid(SECOND));
    recorded_second != observed_second
        || (recorded_fraction != 0
            && observed_fraction != 0
            && recorded_fraction != observed_fraction)
}

/// `mtime` as whole nanoseconds since the Unix epoch, negative before it, or
/// `None` outside what an `i64` holds (about the years 1677 to 2262).
fn mtime_ns(mtime: std::time::SystemTime) -> Option<i64> {
    match mtime.duration_since(std::time::UNIX_EPOCH) {
        Ok(after) => i64::try_from(after.as_nanos()).ok(),
        Err(before) => i64::try_from(before.duration().as_nanos())
            .ok()
            .map(|ns| -ns),
    }
}

/// The inverse of [`mtime_ns`]; `None` when this platform's clock cannot
/// represent the time.
fn mtime_from_ns(ns: i64) -> Option<std::time::SystemTime> {
    let magnitude = std::time::Duration::from_nanos(ns.unsigned_abs());
    if ns < 0 {
        std::time::UNIX_EPOCH.checked_sub(magnitude)
    } else {
        std::time::UNIX_EPOCH.checked_add(magnitude)
    }
}

/// Resolve an inclusive range to its start and length, clamping its end to EOF.
fn cached_range_window(size: u64, range: &ByteRange) -> Result<(u64, u64)> {
    if size == 0 || range.start >= size {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "byte range is outside the object",
        ));
    }
    if let Some(end) = range.end_inclusive
        && end < range.start
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "byte range end precedes start",
        ));
    }
    let end = range.end_inclusive.unwrap_or(size - 1).min(size - 1);
    Ok((range.start, end - range.start + 1))
}

async fn read_cached_range(
    path: &Path,
    size: u64,
    range: &ByteRange,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    let (start, len) = cached_range_window(size, range)?;
    if let Some(cap) = max_bytes
        && len > cap
    {
        return Err(crate::read_helpers::read_bytes_max_bytes_error(cap));
    }
    let len = usize::try_from(len).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            "byte range is too large to buffer",
        )
    })?;
    let path = path.to_path_buf();
    tokio::task::spawn_blocking(move || {
        use std::io::{Read, Seek, SeekFrom};

        let mut file = std::fs::File::open(path)?;
        file.seek(SeekFrom::Start(start))?;
        let mut bytes = vec![0u8; len];
        file.read_exact(&mut bytes)?;
        Ok::<_, std::io::Error>(bytes)
    })
    .await
    .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?
    .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))
}

async fn stream_cached_range(
    path: &Path,
    size: u64,
    range: &ByteRange,
    lease: Option<ovstorage_cache::Lease>,
) -> Result<ReadStream> {
    use futures::StreamExt;
    use tokio::io::{AsyncReadExt, AsyncSeekExt};

    let (start, len) = cached_range_window(size, range)?;
    let mut file = tokio::fs::File::open(path)
        .await
        .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?;
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?;
    // A range can cover the whole object. Keep streaming callers bounded by
    // the chunk size and retain the CAS lease until the stream is dropped.
    let reader = tokio_util::io::ReaderStream::with_capacity(file.take(len), 64 * 1024);
    Ok(Box::pin(reader.map(move |chunk| {
        let _lease = &lease;
        chunk.map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))
    })))
}

fn slice_window(bytes: &[u8], range: &ByteRange) -> Result<Vec<u8>> {
    let (start, len) = cached_range_window(bytes.len() as u64, range)?;
    Ok(bytes[start as usize..(start + len) as usize].to_vec())
}

/// Stage a delegate and prove its copied length before publishing its content key.
async fn fill_ranged_delegate(
    cache: &Arc<Cache>,
    key: &str,
    validator: &EntryValidator,
    path: &std::path::Path,
    size: u64,
    cancel: Option<&CancellationToken>,
    ticket: Option<Arc<RangeFillTicket>>,
) -> Result<Option<ovstorage_cache::ByteCachePut>> {
    use tokio::io::AsyncReadExt as _;

    let copy = async {
        let mut file = tokio::fs::File::open(path).await.ok()?;
        let mut put = cache.begin_streaming_put(key, Some(size)).ok()?;
        let mut buffer = vec![0; 64 * 1024];
        loop {
            let len = file.read(&mut buffer).await.ok()?;
            if len == 0 {
                break;
            }
            #[expect(
                clippy::disallowed_methods,
                reason = "delegate copies use a 64 KiB buffer"
            )]
            put.write_chunk(&buffer[..len]).ok()?;
        }
        (put.staged_len() == size).then_some(put)
    };
    let put = tokio::select! {
        biased;
        _ = async {
            match cancel {
                Some(cancel) => cancel.cancelled().await,
                None => std::future::pending::<()>().await,
            }
        } => return Err(Error::new(ErrorCode::Cancelled, "ranged fill cancelled")),
        put = copy => put,
    };
    let Some(put) = put else { return Ok(None) };
    let cache = cache.clone();
    let cancel = cancel.cloned();
    let validator = validator.clone();
    blocking::run(move |pool| {
        let _ticket = ticket;
        let staged = put;
        if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
            return Err(Error::new(ErrorCode::Cancelled, "ranged fill cancelled"));
        }
        let Ok(entry) = pool.commit(staged, &validator) else {
            return Ok(None);
        };
        let Ok(Some(lease)) = cache.lease(&entry.cas_key) else {
            return Ok(None);
        };
        Ok(Some(ovstorage_cache::ByteCachePut {
            entry,
            lease: Some(lease),
        }))
    })
    .await
    .unwrap_or(Ok(None))
}

/// Whether `info` supplies non-strong route evidence: an unusable etag or a
/// weak whole-object validator, including implicit size/mtime. An absent etag
/// without both fallback fields carries no evidence and returns false.
fn lacks_strong_validator(info: &ObjectInfo) -> bool {
    info.etag
        .as_deref()
        .is_some_and(|etag| etag.is_empty() || info.etag_strength != EtagStrength::Strong)
        || (info.etag.is_none() && info.size.is_some() && info.mtime.is_some())
}

fn disproves_cached_validator(info: &ObjectInfo) -> bool {
    ProvenValidator::whole(info).is_none() && info.etag.is_some()
}

fn route_evidence(
    stat: Option<&ObjectInfo>,
    result: Option<&ObjectInfo>,
) -> Option<RouteValidator> {
    if stat.and_then(ProvenValidator::proved).is_some()
        || result.and_then(ProvenValidator::proved).is_some()
    {
        Some(RouteValidator::Strong)
    } else if stat.is_some_and(lacks_strong_validator) {
        Some(RouteValidator::Pending)
    } else {
        None
    }
}

/// A pin needs a successful stat naming its version. A cold skip defers
/// that check until the result supplies its own proof.
fn pin_admits(if_match: Option<&str>, probe: &ValidatorProbe) -> bool {
    probe.stat_skipped
        || if_match.is_none_or(|pin| {
            probe.observed_info.as_ref().is_some_and(|info| {
                ProvenValidator::proved(info).is_some()
                    && info.etag.as_deref() == Some(pin)
                    && probe.validator.as_deref() == Some(ProvenValidator::strong_key(pin).as_str())
            })
        })
}

fn result_honours_pin(if_match: Option<&str>, proof: &ProvenValidator) -> bool {
    if_match.is_none_or(|pin| ProvenValidator::strong_key(pin) == proof.etag())
}

/// The layer's [`ALLOW_NETWORK_FILESYSTEM_KEY`]: `false` when it is not set,
/// refused with `InvalidArgument` when it is not a boolean, since reading a
/// wrong-typed value as `false` would refuse a root the operator meant to
/// allow without saying why.
pub fn allow_network_filesystem(config: &LayerConfig) -> Result<bool> {
    match config.get(ALLOW_NETWORK_FILESYSTEM_KEY) {
        None => Ok(false),
        Some(ConfigValue::Bool(value)) => Ok(*value),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("cache config `{ALLOW_NETWORK_FILESYSTEM_KEY}` must be a boolean"),
        )),
    }
}

/// The build-time policy for a cache that cannot be opened; defaults to `fail`.
/// Configuration errors are refused regardless of this policy.
pub fn when_unusable(config: &LayerConfig) -> Result<WhenUnusable> {
    match config.get(WHEN_UNUSABLE_KEY) {
        None => Ok(WhenUnusable::Fail),
        Some(ConfigValue::String(value)) => WhenUnusable::parse(value).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "cache config `{WHEN_UNUSABLE_KEY}` must be one of: {}",
                    WhenUnusable::ACCEPTED.join(", ")
                ),
            )
        }),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("cache config `{WHEN_UNUSABLE_KEY}` must be a string"),
        )),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RangeMiss {
    PassThrough,
    Fill,
}

impl RangeMiss {
    const ACCEPTED: [&'static str; 2] = [Self::PassThrough.as_str(), Self::Fill.as_str()];

    fn parse(value: &str) -> Option<Self> {
        match value {
            "pass_through" => Some(Self::PassThrough),
            "fill" => Some(Self::Fill),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::PassThrough => "pass_through",
            Self::Fill => "fill",
        }
    }
}

/// Resolve the ranged-miss policy and its whole-object byte bound before open.
fn range_fill(config: &LayerConfig, max_object_bytes: Option<u64>) -> Result<Option<u64>> {
    let policy = match config.get("range_miss") {
        None => RangeMiss::PassThrough,
        Some(ConfigValue::String(value)) => RangeMiss::parse(value).ok_or_else(|| {
            Error::new(
                ErrorCode::InvalidArgument,
                format!(
                    "cache config `range_miss` must be one of: {}",
                    RangeMiss::ACCEPTED.join(", ")
                ),
            )
        })?,
        Some(_) => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                "cache config `range_miss` must be a string",
            ));
        }
    };
    let range_fill_max_object_bytes = config
        .get("range_fill_max_object_bytes")
        .map(|value| config_u64(value, "range_fill_max_object_bytes"))
        .transpose()?;
    if let (Some(range_bound), Some(object_bound)) = (range_fill_max_object_bytes, max_object_bytes)
        && range_bound > object_bound
    {
        return Err(Error::new(
            ErrorCode::InvalidArgument,
            "cache config `range_fill_max_object_bytes` must not exceed `max_object_bytes`",
        ));
    }
    match policy {
        RangeMiss::PassThrough => Ok(None),
        RangeMiss::Fill => range_fill_max_object_bytes
            .or(max_object_bytes)
            .map(Some)
            .ok_or_else(|| {
                Error::new(
                    ErrorCode::InvalidArgument,
                    "cache config `range_miss = fill` requires `range_fill_max_object_bytes` \
                     or `max_object_bytes`",
                )
            }),
    }
}

/// The index lives inside the store, so a separate root is invalid.
fn refuse_state_root(config: &LayerConfig) -> Result<()> {
    if config.get("state_root").is_none() {
        return Ok(());
    }
    let cache_root = match config.get("cache_root") {
        Some(ConfigValue::String(value)) => Some(PathBuf::from(value)),
        _ => None,
    };
    Err(state_root_refusal("`state_root`", cache_root.as_deref()))
}

fn require_path(config: &LayerConfig, key: &str) -> Result<PathBuf> {
    match config.get(key) {
        Some(ConfigValue::String(value)) => Ok(PathBuf::from(value)),
        Some(_) => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("byte cache config `{key}` must be a string path"),
        )),
        None => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("byte cache config requires `{key}`"),
        )),
    }
}

/// A shared byte-cache stream-tee generations registry (the resurrection
/// guard map). A host that reuses one [`Cache`] across a rebuild — the broker's
/// SIGHUP `reload`, which process-caches the `Arc<Cache>` by `cache_root`
/// — threads the SAME registry into every
/// `ByteCacheWrapper` built over that cache, so an in-flight tee registered by a
/// pre-reload wrapper still observes a post-reload mutation's generation bump
/// and refuses to resurrect a stale row. Without a shared registry each wrapper
/// mints its own map, and an old-Stack tee could commit stale bytes a
/// new-Stack mutation had cleared. Cheap to clone (an `Arc`).
#[derive(Clone, Default)]
pub struct ByteCacheGenerations(Arc<Mutex<GenerationMap>>);

impl ByteCacheGenerations {
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether two handles share the same underlying registry (`Arc::ptr_eq`) —
    /// the invariant the process-cache-by-`cache_root` reuse must preserve.
    pub fn shares_registry_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

/// [`WrapperFactory`] for the `byte_cache` wrapper kind ([`BYTE_CACHE_KIND`]).
#[derive(Default)]
pub struct ByteCacheWrapperFactory {
    /// When set, created wrappers reuse this cache instance so a rebuilt Stack
    /// can share the host's byte cache rather than opening a fresh one from
    /// `cache_root`.
    cache: Option<Arc<Cache>>,
    /// When set, created wrappers share this tee-generations registry instead of
    /// minting a fresh one, so wrappers rebuilt over one process-cached `Cache`
    /// share the resurrection guard across a SIGHUP reload.
    generations: Option<ByteCacheGenerations>,
}

impl ByteCacheWrapperFactory {
    /// Build a factory whose wrappers reuse `cache`,
    /// ignoring `cache_root` and retaining the cache's existing options.
    /// Other config keys are validated even when the cache is injected. Each
    /// wrapper mints a fresh tee-generations registry (one wrapper owns the
    /// registry, so the guard holds).
    pub fn with_cache(cache: Arc<Cache>) -> Self {
        Self {
            cache: Some(cache),
            generations: None,
        }
    }

    /// Build a factory whose wrappers reuse `cache` AND share `generations`. A
    /// host reusing one `Cache` across a rebuild (the broker's SIGHUP reload)
    /// threads the SAME registry keyed by the same `cache_root`, so an in-flight
    /// tee from a pre-reload wrapper still sees a post-reload mutation's bump.
    pub fn with_cache_and_generations(
        cache: Arc<Cache>,
        generations: ByteCacheGenerations,
    ) -> Self {
        Self {
            cache: Some(cache),
            generations: Some(generations),
        }
    }
}

#[async_trait]
impl WrapperFactory for ByteCacheWrapperFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = descriptor(BYTE_CACHE_KIND, LayerType::Wrapper, false);
        descriptor.config_schema = vec![
            cache_config_field(
                ovstorage_layer::product_identity::PRODUCT_NAME_KEY,
                "Product name",
                ConfigFieldKind::Text,
                false,
                "Product name declared by the host",
            ),
            cache_config_field(
                ovstorage_layer::product_identity::PRODUCT_VERSION_KEY,
                "Product version",
                ConfigFieldKind::Text,
                false,
                "Product version declared by the host",
            ),
            cache_config_field(
                "cache_root",
                "Cache root",
                ConfigFieldKind::Path,
                true,
                "Directory holding the store and its index under `<cache_root>/ovcache-1/state`",
            ),
            cache_config_field(
                "max_bytes",
                "Max bytes",
                ConfigFieldKind::Integer,
                false,
                &format!(
                    "Cache size budget in bytes; the cache is evicted back toward it, least recently used first (default {}, 50 GiB)",
                    crate::DEFAULT_BYTE_CACHE_MAX_BYTES
                ),
            ),
            cache_config_field(
                ALLOW_NETWORK_FILESYSTEM_KEY,
                "Allow a network filesystem",
                ConfigFieldKind::Bool,
                false,
                "Open a `cache_root` on a network filesystem (NFS, SMB, FUSE, ...), which is \
                 refused by default: the index's SQLite WAL and flocks are not reliable \
                 across hosts there. Default false",
            ),
            cache_config_field(
                WHEN_UNUSABLE_KEY,
                "When cache is unusable",
                ConfigFieldKind::Enum {
                    source: EnumSource::Static(vec!["fail".into(), "pass_through".into()]),
                },
                false,
                "Behavior when the root is refused as a network filesystem, cannot be \
                 created/written, stays locked for 30 seconds or has an incompatible schema, or its index \
                 cannot be opened: fail (default) or pass_through to the inner layer",
            ),
            cache_config_field(
                "max_streaming_fills",
                "Max concurrent streaming fills",
                ConfigFieldKind::Integer,
                false,
                "Optional cap on concurrent streaming (tee) cache fills; at the limit a \
                 streaming read serves uncached (default 64). `0` disables streaming fills",
            ),
            cache_config_field(
                "partition",
                "Policy partition",
                ConfigFieldKind::Text,
                false,
                "Cache-key partition prefix isolating tenants/policies (default `local`)",
            ),
            cache_config_field(
                "lost_backing_fallback",
                "Serve on lost backing store",
                ConfigFieldKind::Bool,
                false,
                "Treat a NotFound validator stat as unavailability and serve the last \
                 proven content (the broker's survive-backing-loss contract); default \
                 false — an out-of-band-deleted object stops being served",
            ),
            cache_config_field(
                "max_object_bytes",
                "Max cacheable object bytes",
                ConfigFieldKind::Integer,
                false,
                "Per-object fill cap: a read whose body exceeds it streams through \
                 uncached (the tee aborts mid-stream) and a brokered delegate over it \
                 passes through unwarmed; unset = unbounded",
            ),
            cache_config_field(
                "range_miss",
                "Ranged cache miss policy",
                ConfigFieldKind::Enum {
                    source: EnumSource::Static(
                        RangeMiss::ACCEPTED.into_iter().map(String::from).collect(),
                    ),
                },
                false,
                "Ranged miss policy: pass_through (default) or fill. Whole-object fill \
                 can fetch more bytes than requested and requires a bounded object size",
            ),
            cache_config_field(
                "range_fill_max_object_bytes",
                "Max whole-object bytes for a ranged fill",
                ConfigFieldKind::Integer,
                false,
                "Whole-object size limit for range_miss = fill (defaults to \
                 max_object_bytes); must not exceed max_object_bytes when set. \
                 Filling may fetch the entire object for a small requested range",
            ),
            cache_config_field(
                "warm_delegates",
                "Warm local delegates",
                ConfigFieldKind::Bool,
                false,
                "Warm a cacheable `LocalDelegate` read into the CAS (pre-read capped by \
                 `max_object_bytes`) even without the broker read hint — the bespoke \
                 broker stack's way to opt into delegate warming; default false",
            ),
            cache_config_field(
                "watch_invalidation",
                "Watch invalidation",
                ConfigFieldKind::Bool,
                false,
                "Open background watches for watch-capable roots and invalidate cached bytes \
                 on out-of-band changes (default false)",
            ),
            // Retired, and refused by `refuse_state_root`. A host refuses a
            // layer key its kind does not declare before it calls the factory,
            // so the key is declared to let that refusal, which says where
            // the index lives, reach the
            // operator.
            ConfigField {
                advanced: true,
                ..cache_config_field(
                    "state_root",
                    "State root (retired)",
                    ConfigFieldKind::Path,
                    false,
                    "Retired. Drop this key. The index lives in `<cache_root>/ovcache-1/state` and a separate index is not carried over",
                )
            },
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
        refuse_state_root(config)?;
        let config_schema = self.descriptor().config_schema;
        for key in config.keys() {
            if !ovstorage_layer::product_identity::is_product_identity_key(key)
                && !config_schema.iter().any(|field| field.key == *key)
            {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    format!("unknown byte cache config key `{key}`"),
                ));
            }
        }
        let cache_root = if self.cache.is_none() {
            let root = require_path(config, "cache_root")?;
            ovstorage_cache::refuse_format_named_root(&root)?;
            Some(root)
        } else {
            None
        };
        let mut options = crate::byte_cache_size_options(
            config
                .get("max_bytes")
                .map(|value| config_u64(value, "max_bytes"))
                .transpose()?,
        );
        if let Some(value) = config.get("max_streaming_fills") {
            options.max_streaming_fills = Some(config_u64(value, "max_streaming_fills")? as usize);
        }
        let identity =
            ovstorage_layer::product_identity::ProductIdentity::take(&mut config.clone())?;
        options.application = ovstorage_cache::ApplicationIdentity {
            name: identity.name().map(str::to_owned),
            version: identity.version().map(str::to_owned),
        };
        options.allow_network_filesystem = allow_network_filesystem(config)?;
        let when_unusable = when_unusable(config)?;
        let partition = match config.get("partition") {
            None => "local".to_string(),
            Some(ConfigValue::String(value)) => value.clone(),
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "cache config `partition` must be a string",
                ));
            }
        };
        // Wrong-typed values fail the build (matching `config_u64`'s
        // convention): silently defaulting to `false` would build the
        // broker's composition with its survive-backing-loss behavior off.
        let lost_backing_fallback = match config.get("lost_backing_fallback") {
            None => false,
            Some(ConfigValue::Bool(value)) => *value,
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "cache config `lost_backing_fallback` must be a boolean",
                ));
            }
        };
        let max_object_bytes = match config.get("max_object_bytes") {
            Some(value) => Some(config_u64(value, "max_object_bytes")?),
            None => None,
        };
        let range_fill = range_fill(config, max_object_bytes)?;
        // Wrong-typed values fail the build (matching the `lost_backing_fallback`
        // convention above): silently defaulting to `false` would build the
        // broker's bespoke stack with delegate warming off.
        let warm_delegates = match config.get("warm_delegates") {
            None => false,
            Some(ConfigValue::Bool(value)) => *value,
            Some(_) => {
                return Err(Error::new(
                    ErrorCode::InvalidArgument,
                    "cache config `warm_delegates` must be a boolean",
                ));
            }
        };
        let watch_invalidation = parse_watch_invalidation(config)?;
        // Opening and reading the fixed budget form one build-time usability
        // decision. No cache work or notification drain starts before it succeeds.
        let provided = self.cache.clone();
        let root = cache_root.clone();
        let open = move || -> Result<(Arc<AvailabilityCache>, Option<u64>)> {
            let cache = match provided {
                Some(cache) => cache,
                None => Arc::new(Cache::open_with_options(
                    CacheConfig {
                        cache_root: root.expect("validated cache_root"),
                    },
                    options,
                )?),
            };
            let status = cache.status()?;
            let cache = AvailabilityCache::new(cache, status.state_dir);
            Ok((Arc::new(cache), status.max_bytes))
        };
        // The task that releases the store lock may need this same runtime worker.
        let opened = match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                let dispatch = tracing::dispatcher::get_default(Clone::clone);
                let span = tracing::Span::current();
                runtime
                    .spawn_blocking(move || {
                        tracing::dispatcher::with_default(&dispatch, || span.in_scope(open))
                    })
                    .await
                    .map_err(|error| {
                        Error::new(
                            ErrorCode::Internal,
                            format!("cache open task failed: {error}"),
                        )
                    })?
            }
            Err(_) => open(),
        };
        let (cache, max_cache_bytes) = match opened {
            Ok(opened) => opened,
            Err(reason) if when_unusable == WhenUnusable::PassThrough && self.cache.is_none() => {
                let layer = PassThroughByteCacheLayer {
                    name: name.to_string(),
                    descriptor: self.descriptor(),
                    inner,
                    cache_root: cache_root.expect("validated cache_root"),
                    reason,
                };
                let network_override = (layer.reason.code() == ErrorCode::NetworkFilesystemRefused)
                    .then_some("allow_network_filesystem = true or OVSTORAGE_ALLOW_NETWORK_FS=1");
                tracing::warn!(
                    cache_root = %layer.cache_root.display(),
                    code = ?layer.reason.code(),
                    reason = %layer.reason,
                    override = network_override,
                    "byte cache is pass-through because its root is unusable"
                );
                return Ok(Arc::new(layer));
            }
            Err(error) => return Err(error),
        };
        let watch_inner = inner.clone();
        // Reclaim rows from the abandoned cache namespaces before serving:
        // they are unreachable under the current keys, so nothing else will
        // ever remove them.
        sweep_legacy_cache_rows(&cache, &partition);
        let wrapper = Arc::new(ByteCacheWrapper {
            name: name.to_string(),
            descriptor: self.descriptor(),
            watch_state: CacheWatchState::new(watch_invalidation),
            route_validators: Arc::new(RouteValidators::new()),
            in_place_roots: Mutex::default(),
            #[cfg(test)]
            fill_clock: None,
            route_discovery: Mutex::default(),
            fill_skip_warnings: Mutex::default(),
            inner,
            cache,
            partition,
            lost_backing_fallback,
            max_object_bytes,
            range_fill,
            range_fills: Arc::new(Mutex::new(HashMap::new())),
            max_cache_bytes,
            warm_delegates,
            // Share the injected registry (SIGHUP reuse across wrappers over one
            // process-cached `Cache`); otherwise mint a fresh one.
            generations: match &self.generations {
                Some(shared) => shared.0.clone(),
                None => Arc::new(Mutex::new(HashMap::new())),
            },
        });
        // Own the notification drains here so they travel with the cache layer
        // (host-agnostic). As the top-most cache layer (byte composes
        // above metadata), pulling this layer's `watch_directory` fires both
        // this cache's and the metadata cache's invalidation hooks.
        //
        // The drain's lifecycle sweeps share the body of the wrapper's own
        // `invalidate_cached_subtree` — forward down the chain, then clear
        // this cache and log a swallowed failure (at `debug` here, where a
        // persistent failure would repeat per event or lapse). Events already
        // reach every layer, because they travel back up through the stacked
        // `watch_directory` wrappers; these sweeps are invoked directly by the
        // layer owning the drain, so they need the explicit path, and
        // `invalidate_cached_subtree` forwards by default so an intervening
        // wrapper participates without knowing about caches.
        //
        // How far down depends on how the stack was built, and it stops at the
        // first plugin boundary. `invalidate_cached_subtree` has no ABI slot, so
        // a `ForeignVtableLayer` overrides neither it nor `inner_layer` and
        // takes the no-op default. Composed natively — the tests here, and any
        // host linking these wrappers directly — the sweep reaches the metadata
        // cache. Loaded from `libovstorage_plugin_cache`, where the two
        // factories are exported separately and the host chains them, this
        // layer's `inner` is such a proxy and the sweep clears byte rows only.
        // The metadata rows it cannot reach expire on their own — `ttl_seconds`
        // defaults to 30s — so that composition degrades to bounded staleness
        // rather than to the unbounded kind, which is the byte cache's, and the
        // byte cache is the one this sweep always clears.
        let sweep_wrapper = Arc::downgrade(&wrapper);
        wrapper.watch_state.start(
            wrapper.clone() as Arc<dyn Layer>,
            watch_inner,
            watch_invalidation,
            Arc::new(move |prefix| {
                // Weak like the drain's own layer handle: a sweep must not
                // keep a torn-down layer (and its cache) alive.
                if let Some(wrapper) = sweep_wrapper.upgrade() {
                    wrapper.sweep_cached_subtree(prefix, true);
                }
            }),
        );
        Ok(wrapper)
    }
}

/// Forwards unchanged after a build-time decision that the cache is unusable.
/// This layer never starts a watch drain or touches the cache root, even if
/// the root becomes usable later; rebuilding the stack makes a new decision.
struct PassThroughByteCacheLayer {
    name: String,
    descriptor: LayerKindDescriptor,
    inner: LayerHandle,
    cache_root: PathBuf,
    reason: Error,
}

#[async_trait]
impl Layer for PassThroughByteCacheLayer {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        self.inner_layer()?.root_info_for_cached(url, cx)
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn byte_cache_failure(&self, target: &str) -> Result<Option<Error>> {
        if target == self.name {
            Ok(Some(self.reason.clone()))
        } else {
            self.inner.byte_cache_failure(target)
        }
    }

    fn supports_buffered_write_capture(&self) -> bool {
        self.inner.supports_buffered_write_capture()
    }
}

/// Locality answers for an inner layer that cannot answer
/// [`Layer::root_info_for_cached`].
///
/// The answer comes from the inner layer's own root table
/// ([`Layer::list_address_roots`]), selected the way the router selects a
/// route: the most specific covering root, then a scheme fallback root. A
/// memo of earlier `root_info_for` answers cannot do this, because an ancestor
/// learned first is not the selected root for an address under a more
/// specific route it has not seen yet. Every item or error on the snapshot's
/// update stream, a connection change and a subtree invalidation drop the
/// snapshot. An address whose selected root is an alias projection, or that no
/// root covers, asks `root_info_for` on every call; so does every address once
/// `list_address_roots` fails, its stream ends, or a `root_info_for` answer
/// contradicts the snapshot, until the next drop.
#[derive(Default)]
struct InPlaceRoutes {
    state: InPlaceRoutesState,
    generation: u64,
}

#[derive(Default)]
enum InPlaceRoutesState {
    #[default]
    Unknown,
    Unavailable,
    Snapshot(InPlaceSnapshot),
}

struct InPlaceSnapshot {
    // Cancel the producer before dropping the update stream: a foreign pull
    // may be parked waiting for a root event that never arrives.
    _cancel_on_drop: tokio_util::sync::DropGuard,
    roots: ovstorage_plugin::routing::RouteTable<()>,
    updates: Option<RootInfoUpdateStream>,
}

enum InPlaceLookup {
    Answer(bool),
    Ask,
    Fetch(u64),
}

impl InPlaceRoutes {
    fn lookup(&mut self, address: &Url) -> InPlaceLookup {
        use futures::FutureExt as _;
        use futures::StreamExt as _;

        let InPlaceRoutesState::Snapshot(InPlaceSnapshot { roots, updates, .. }) = &mut self.state
        else {
            return match self.state {
                InPlaceRoutesState::Unknown => InPlaceLookup::Fetch(self.generation),
                _ => InPlaceLookup::Ask,
            };
        };
        if let Some(stream) = updates {
            match stream.next().now_or_never() {
                None => {}
                Some(Some(_)) => {
                    self.clear();
                    return InPlaceLookup::Fetch(self.generation);
                }
                Some(None) => {
                    self.distrust();
                    return InPlaceLookup::Ask;
                }
            }
        }
        let selected = roots.lookup(address).map(|(root, ())| root);
        match selected {
            // An alias root presents its terminal's properties for the alias
            // prefix, but an address below it may resolve under a more
            // specific route.
            Some(root)
                if root.alias_state.is_none()
                    && !matches!(root.source, ovstorage_layer::RouteSource::Alias { .. }) =>
            {
                InPlaceLookup::Answer(root.reads_in_place)
            }
            _ => InPlaceLookup::Ask,
        }
    }

    fn install(&mut self, generation: u64, snapshot: InPlaceSnapshot) {
        if generation != self.generation {
            return;
        }
        self.state = InPlaceRoutesState::Snapshot(snapshot);
    }

    fn unavailable(&mut self, generation: u64) {
        if generation == self.generation {
            self.state = InPlaceRoutesState::Unavailable;
        }
    }

    fn distrust(&mut self) {
        self.state = InPlaceRoutesState::Unavailable;
    }

    fn clear(&mut self) {
        self.state = InPlaceRoutesState::Unknown;
        self.generation = self.generation.wrapping_add(1);
    }
}

/// Caches object bytes, keyed by the object's **validator**: the cache
/// key is `partition\u{5}canonical_address\0etag`, so an entry is tied to the
/// object version it was read from. Composes **above**
/// `RedirectFollowerWrapper` so it caches *post-redirect* bytes.
///
/// **Validator lookups.** Whole-object reads and materializations check for
/// cached bytes under the whole-object validator from an inner `stat`. A pinned lookup
/// requires a successful stat matching `if_match`. With the default range
/// policy, a ranged read can use the same stat to serve a window of a cached
/// full object; a pinned range also requires the stat to match `if_match`.
/// Ranged misses pass through without filling.
///
/// These operations skip the stat when the route is recorded as strong and
/// the exact address has neither a live availability marker nor a content row.
/// A cold whole-object fill uses the result's own validator; a pin requires a
/// matching strong etag. A weak or unusable validator observed on a stat or
/// result disables this skip for the root for the rest of the process,
/// starting with the operation that identifies the root.
///
/// **Consistency bound.** Composed above a metadata cache, the validating stat
/// may be served from a TTL-fresh metadata
/// entry: for out-of-band changes with no watcher, the freshness guarantee
/// is bounded by the metadata cache's TTL rather than lasting until the next
/// mutation, and governed by the one TTL knob
/// an operator already tunes. A byte cache composed WITHOUT a metadata cache
/// obtains the validating stat directly from the backend.
/// **Fills use the result's own validator**: strong or weak nonempty etags,
/// or size plus whole-second mtime only when the etag is absent. A
/// superseded validator's entry is unreachable by construction on the strict
/// path, and its content row is best-effort reclaimed — the availability
/// index names the exact predecessor, so each new fill prunes the row it
/// supersedes ([`ByteCacheWrapper::record_latest`]) and every mutation
/// through this stack reclaims the row it clears
/// ([`ByteCacheWrapper::clear_latest`] /
/// [`SubtreeClear`]) — keeping the steady state at ~one
/// content row per address even below the eviction target, with
/// size-budget eviction as the backstop only when the index entry itself was
/// evicted.
///
/// Since the v2 `Layer::read` is a single slot (no `read_bytes` vs
/// `read_stream` caller intent), the wrapper caches a `ReadResult::Bytes`
/// result directly and **tees** a cacheable `ReadResult::Stream` into the
/// cache as its chunks pass to the caller (spooling to a disk staging file,
/// committing only on clean stream completion, capped by `max_object_bytes` —
/// so the whole object is never held in memory and a cancelled/truncated read
/// leaves no half-cached row). A `LocalDelegate` is warmed via the brokered
/// pre-read-capped spool below. `materialize` caches the staged file with a
/// [`Lease`](ovstorage_cache::Lease). Writes cache write-through under the write
/// result's new validator: a buffered (`Body::Bytes`) write stores its whole
/// buffer, and a streamed (`Body::Stream`) write tees chunk-by-chunk into a
/// staging file as the backend drains it — the write counterpart of the read
/// stream tee, capped by `max_object_bytes` and guarded, committing only
/// on clean completion so a cancelled/failed/over-cap streamed write leaves no
/// half-cached row.
struct ByteCacheWrapper {
    name: String,
    descriptor: LayerKindDescriptor,
    watch_state: CacheWatchState,
    route_validators: Arc<RouteValidators>,
    in_place_roots: Mutex<InPlaceRoutes>,
    #[cfg(test)]
    fill_clock: Option<Arc<Mutex<std::time::SystemTime>>>,
    route_discovery: Mutex<HashMap<String, Weak<tokio::sync::Mutex<()>>>>,
    /// The `(reason, origin)` pairs already reported at WARN. Diagnostic only:
    /// no cache, fill or validator-stat decision reads it.
    fill_skip_warnings: Mutex<HashSet<(FillSkip, String)>>,
    inner: LayerHandle,
    cache: Arc<AvailabilityCache>,
    partition: String,
    /// When set (the broker's composition), a `NotFound` validator stat is
    /// treated as lost backing store and the availability fallback may
    /// answer; by default `NotFound` is a definitive answer and the cache is
    /// bypassed, so an out-of-band-deleted object stops being served.
    lost_backing_fallback: bool,
    /// Per-object fill cap and cache-DoS gate. A streamed body past it aborts the tee
    /// mid-stream (the caller's stream continues intact); `None` = unbounded.
    max_object_bytes: Option<u64>,
    /// Resolved whole-object byte bound for `range_miss = fill`; `None` means
    /// pass-through. Enables ranged hits from complete cached objects.
    range_fill: Option<u64>,
    /// Active whole-object ranged fills, keyed by content identity.
    range_fills: Arc<RangeFillMap>,
    /// The cache's whole-store size budget, read once at construction. Used to
    /// refuse objects that cannot coexist with their own availability row; see
    /// [`Self::within_object_cap`]. `None` = unbudgeted, so nothing is refused.
    ///
    /// **Partial coverage.** The refusal is applied only where
    /// [`Self::within_object_cap`] is called: the three buffered
    /// `ReadResult::Bytes` fills. It is NOT applied to the read stream tee, the
    /// streamed write-through, buffered write-through, delegate warming, or
    /// `materialize` — which are the paths large objects actually take, so the
    /// degradation it exists to refuse is still reachable there. Those fills
    /// learn their size only as they stream (or, for `materialize`, are
    /// deliberately uncapped), so gating them means a running total against the
    /// budget rather than a check, and that is a larger change than this one.
    max_cache_bytes: Option<u64>,
    /// Warm cacheable `LocalDelegate` reads into the CAS for the broker.
    warm_delegates: bool,
    /// Per-address mutation generation for the stream-tee resurrection guard.
    /// A tee registers its address on start ([`TeeRegistration`]),
    /// capturing the address's current generation; a mutation through this
    /// stack ([`bump_generation_key`] / [`Self::clear_latest`] / the
    /// write-through fill / a subtree clear) advances the generation of every
    /// *registered* address; and the tee publishes its fill only if the
    /// generation is unchanged at commit — so a mutation (e.g. a delete) that
    /// lands while a caller holds the read stream open is prevented from being
    /// undone by the tee later re-publishing the content + availability index.
    ///
    /// Entries are ref-counted by in-flight tees and observed-row clears,
    /// not retained for the lifetime of the address.
    ///
    /// The generation check is read-then-commit, so a mutation landing between
    /// the check and the availability publish slips past *it*; the persisted
    /// availability row's publication fence (see [`encode_avail`]) is what
    /// covers that window, and it covers the buffered fills the generation map
    /// does not track at all.
    generations: Arc<Mutex<GenerationMap>>,
}

type RangeFillMap = Mutex<HashMap<String, tokio::sync::watch::Receiver<()>>>;

/// Removes the flight before closing the channel. The read and its publication
/// tasks share ownership so followers wait until all fill state is settled.
struct RangeFillTicket {
    fills: Arc<RangeFillMap>,
    key: String,
    _sender: tokio::sync::watch::Sender<()>,
}

impl Drop for RangeFillTicket {
    fn drop(&mut self) {
        self.fills
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.key);
    }
}

/// What the pre-read `stat` amounted to, for both questions its caller asks.
///
/// Two separate questions, and only the backend can answer either: which version
/// to key a lookup on, and whether it refused the address outright. They travel
/// together because they are learned by one call, and because deciding the
/// second anywhere else means deciding it without having asked.
struct ValidatorProbe {
    /// The version to key a cache lookup on, when one is usable.
    validator: Option<String>,
    /// Fresh metadata observed with the validator. Cache hits reuse the cached
    /// body but should not discard metadata the backend just returned.
    observed_info: Option<ObjectInfo>,
    /// A stat ran and the backend did not refuse this address.
    ///
    /// Exactly that, and no more: it is false for the refusal codes —
    /// `PermissionDenied`, the auth/credential family, `InvalidArgument` — and
    /// true for every other outcome, including an outage that answered nothing.
    /// It is **not** a statement that the caller has rights, because a backend
    /// may answer `NotFound` for a path the caller may not see, and this layer
    /// cannot tell that from an ordinary absence — nor should it try, since the
    /// metadata layer caches a list-backed negative and the directory holding it
    /// is one a watch has to cover.
    ///
    /// So it closes a refused read choosing a watch prefix. A backend that
    /// masks refusals as absences keeps that capability, and closing it belongs
    /// where the masking happens.
    registers: bool,
    /// Whether the read may snapshot (and, on a cold address, seed) the
    /// availability row before fetching bytes.
    ///
    /// A successful stat with a present etag but no usable whole-object
    /// validator sets this false: it rules out lookup and live fallback for
    /// this operation. A usable result may still fill its content row, but
    /// cannot publish availability without this read-start fence. An absent
    /// stat etag leaves it true because a redirect response may supply a
    /// validator that needs the fence.
    snapshot_fence: bool,
    /// Whether this operation's successful stat already settled a fallback
    /// disproved by an untrusted validator. Completion must not settle it a
    /// second time: a strong publisher landing after the stat-side settlement
    /// is newer evidence and keeps its row.
    untrusted_stat_settled: bool,
    /// The local cold-address check deferred validator and pin proof to the result.
    stat_skipped: bool,
}

impl ValidatorProbe {
    /// No validator, and no evidence this address may name a scope.
    fn silent() -> Self {
        Self {
            validator: None,
            observed_info: None,
            registers: false,
            snapshot_fence: false,
            untrusted_stat_settled: false,
            stat_skipped: false,
        }
    }

    fn skipped() -> Self {
        Self {
            snapshot_fence: true,
            stat_skipped: true,
            ..Self::silent()
        }
    }
}

impl ByteCacheWrapper {
    /// Wall time sampled before the inner fetch for implicit-fill admission.
    fn fill_now(&self) -> std::time::SystemTime {
        #[cfg(test)]
        if let Some(clock) = &self.fill_clock {
            return *clock.lock().unwrap();
        }
        std::time::SystemTime::now()
    }

    /// Returns `(reads_in_place, from_snapshot)` where `from_snapshot`
    /// indicates a `false` answer read from [`InPlaceRoutes`] rather than
    /// from the inner layer's authoritative `root_info_for`.
    async fn reads_in_place(
        &self,
        request: &Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<(bool, bool)> {
        let address = &request.input.address;
        bail_if_cancelled(&cancel)?;
        if let Some(root) = self
            .inner
            .root_info_for_cached(address, &request.extensions)
        {
            return match root {
                Ok(root) => Ok((root.reads_in_place, false)),
                Err(error) if error.code() == ErrorCode::Cancelled => Err(error),
                Err(_) => Ok((false, false)),
            };
        }
        let mut fetched = false;
        loop {
            let lookup = self.in_place_roots.lock().unwrap().lookup(address);
            match lookup {
                InPlaceLookup::Answer(in_place) => return Ok((in_place, !in_place)),
                InPlaceLookup::Fetch(generation) if !fetched => {
                    fetched = true;
                    // Discovery runs without the caller's context, as the
                    // watch drain's does, so one principal's filtered view
                    // never answers for another. The update stream outlives
                    // this request, so it owns a separate cancellation token.
                    // Dropping a pending acquisition or a rejected snapshot
                    // cancels its subscription too.
                    let snapshot_cancel = CancellationToken::new();
                    let cancel_on_drop = snapshot_cancel.clone().drop_guard();
                    let listed = race_cancel(
                        cancel.as_ref(),
                        self.inner
                            .list_address_roots(&Extensions::new(), Some(snapshot_cancel)),
                    )
                    .await;
                    match listed {
                        Ok((snapshot, updates)) => self.in_place_roots.lock().unwrap().install(
                            generation,
                            InPlaceSnapshot {
                                _cancel_on_drop: cancel_on_drop,
                                roots: ovstorage_plugin::routing::RouteTable::build(
                                    snapshot.roots.into_iter().map(|root| (root, ())).collect(),
                                ),
                                updates,
                            },
                        ),
                        Err(error) if error.code() == ErrorCode::Cancelled => {
                            bail_if_cancelled(&cancel)?;
                            self.in_place_roots.lock().unwrap().unavailable(generation);
                        }
                        Err(_) => self.in_place_roots.lock().unwrap().unavailable(generation),
                    }
                }
                InPlaceLookup::Fetch(_) | InPlaceLookup::Ask => break,
            }
        }
        let root = race_cancel(
            cancel.as_ref(),
            self.inner
                .root_info_for(address, &request.extensions, cancel.clone()),
        )
        .await;
        match root {
            Ok(root) => Ok((root.reads_in_place, false)),
            Err(error) if error.code() == ErrorCode::Cancelled => Err(error),
            Err(_) => Ok((false, false)),
        }
    }

    /// Ask the inner layer after a snapshot answered `false` but the route
    /// returned an unguarded `LocalDelegate`. A contradicting answer means the
    /// snapshot does not describe this route, so later operations ask
    /// `root_info_for` until the snapshot is next dropped.
    async fn refresh_in_place_root(
        &self,
        address: &Url,
        extensions: &Extensions,
        cancel: Option<CancellationToken>,
    ) -> Result<bool> {
        let root = race_cancel(
            cancel.as_ref(),
            self.inner
                .root_info_for(address, extensions, cancel.clone()),
        )
        .await;
        match root {
            Ok(root) => {
                if root.reads_in_place {
                    self.in_place_roots.lock().unwrap().distrust();
                }
                Ok(root.reads_in_place)
            }
            Err(error) if error.code() == ErrorCode::Cancelled => Err(error),
            Err(_) => Ok(false),
        }
    }

    fn discovery_lock_for(&self, address: &Url) -> Arc<tokio::sync::Mutex<()>> {
        let origin = ovstorage_layer::origin_only(address);
        let mut locks = self.route_discovery.lock().unwrap();
        if let Some(active) = locks.get(&origin).and_then(Weak::upgrade) {
            return active;
        }
        // Only in-flight identifications and their waiters keep locks alive.
        locks.retain(|_, held| held.strong_count() > 0);
        let lock = Arc::new(tokio::sync::Mutex::new(()));
        locks.insert(origin, Arc::downgrade(&lock));
        lock
    }

    fn fallback_may_be_live(&self, address: &Url) -> bool {
        self.cache
            .lookup_may_be_needed(&availability_index_key(&self.partition, address))
    }

    /// Reports a cacheable result the cache did not store: a DEBUG line per
    /// read, and one WARN per distinct `(reason, origin)` for this layer. A
    /// result served in place (an unguarded local delegate) is not stored by
    /// design, so it logs no WARN. Diagnostic only: no fill or validator-stat
    /// decision reads what this records.
    fn report_fill_skip(&self, address: &Url, info: Option<&ObjectInfo>, in_place: bool) {
        let Some(reason) = FillSkip::of(info) else {
            return;
        };
        tracing::debug!(
            address = %trace_address(address),
            reason = reason.as_str(),
            "byte cache skipped the fill: the read reported no usable validator"
        );
        if in_place {
            return;
        }
        let origin = ovstorage_layer::origin_only(address);
        let first = self
            .fill_skip_warnings
            .lock()
            .unwrap()
            .insert((reason, origin.clone()));
        if first {
            tracing::warn!(
                reason = reason.as_str(),
                origin = %origin,
                "byte cache cannot store reads from this route; see `byte_cache` conditional reads in the configuration docs"
            );
        }
    }

    fn skips_validator_stat(&self, address: &Url) -> bool {
        self.route_validators.only_strong_validators(address)
            && !self.fallback_may_be_live(address)
            && matches!(
                self.cache.has_any_with_prefix(&self.cache_key(address, "")),
                Ok(false)
            )
    }

    async fn identify_validator_route(
        &self,
        request: &Request<ReadRequest>,
        probe: &ValidatorProbe,
        cancel: Option<CancellationToken>,
    ) -> Result<Option<RootInfo>> {
        let address = &request.input.address;
        let Some(stat) = &probe.observed_info else {
            // A live availability row proves an earlier strong fill. Keep it
            // reachable during outages, including across later root discovery.
            if request.input.options.if_match.is_none()
                && probe
                    .validator
                    .as_deref()
                    .is_some_and(ProvenValidator::key_is_strong)
            {
                self.route_validators.mark_strong(address);
            }
            return Ok(None);
        };
        let Some(evidence) = route_evidence(Some(stat), None) else {
            return Ok(None);
        };
        self.identify_route_evidence(address, &request.extensions, evidence, cancel)
            .await
    }

    async fn identify_route_evidence(
        &self,
        address: &Url,
        extensions: &Extensions,
        evidence: RouteValidator,
        cancel: Option<CancellationToken>,
    ) -> Result<Option<RootInfo>> {
        let should_identify = || {
            self.route_validators.should_learn(address)
                || (evidence == RouteValidator::Strong
                    && matches!(
                        self.route_validators.lookup(address),
                        Some(RouteValidator::Pending)
                    ))
        };
        let root = if should_identify() {
            // The origin lock and backend query all belong
            // to this request. Cancellation drops the wait and leaves discovery
            // available to the next caller.
            race_cancel(cancel.as_ref(), async {
                let _discovery = self.discovery_lock_for(address).lock_owned().await;
                if !should_identify() {
                    return Ok(None);
                }
                match self
                    .inner
                    .root_info_for(address, extensions, cancel.clone())
                    .await
                {
                    Ok(root) if address::root_relative_suffix(address, &root).is_some() => {
                        self.route_validators.record(root.clone(), evidence);
                        Ok(Some(root))
                    }
                    Err(error) if error.code() == ErrorCode::Cancelled => {
                        bail_if_cancelled(&cancel)?;
                        Ok(None)
                    }
                    // Unsupported and non-covering scheme fallbacks would
                    // otherwise add a routing hop on every sibling address.
                    _ => {
                        self.route_validators.record_unlearnable(address);
                        Ok(None)
                    }
                }
            })
            .await?
        } else {
            None
        };
        if evidence == RouteValidator::Strong {
            // If discovery could not admit a nested root, its covering root
            // must stay on the validating path.
            self.route_validators.mark_strong(address);
        }
        Ok(root)
    }

    async fn finish_route_observation(
        &self,
        address: &Url,
        root: Option<RootInfo>,
        evidence: Option<RouteValidator>,
        result_context: Option<(Extensions, Option<CancellationToken>)>,
    ) -> Result<()> {
        let Some(evidence) = evidence else {
            return Ok(());
        };
        if let Some(root) = root {
            self.route_validators.record(root, evidence);
        } else if evidence != RouteValidator::Strong {
            self.route_validators.observe(address, evidence);
        } else if let Some((extensions, cancel)) = result_context
            && matches!(
                self.route_validators
                    .remember_strong_if_unidentified(address),
                Some(RouteValidator::Pending)
            )
        {
            // A strong stat was handled before the fetch. Result-only strength
            // under a weak covering root may belong to a nested route.
            self.identify_route_evidence(address, &extensions, evidence, cancel)
                .await?;
        }
        Ok(())
    }

    async fn read_range_with_fill(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let address = &request.input.address;
        let options = &request.input.options;
        let range = options.range.as_ref().expect("ranged read dispatch");
        let probe = self
            .lookup_etag(&request.extensions, address, cancel.clone())
            .await?;
        // A ranged fill can publish the same whole-object fallback as an
        // ordinary read. Remember its strong stat even before root discovery.
        if probe
            .observed_info
            .as_ref()
            .and_then(ProvenValidator::proved)
            .is_some()
        {
            self.route_validators.mark_strong(address);
        }
        if probe.registers {
            self.watch_state.note_cached(address);
        }
        if let Some(hit) = self.ranged_cache_hit(&request, &probe).await? {
            return Ok(hit);
        }
        let bound = self.range_fill.expect("fill dispatch");
        if let Some(info) = &probe.observed_info
            && let Some(proof) = ProvenValidator::proved(info)
            && probe.validator.as_deref() == Some(proof.etag())
            && options
                .if_match
                .as_deref()
                .is_none_or(|etag| ProvenValidator::strong_key(etag) == proof.etag())
            && let Some(size) = info.size
            && size <= bound
            && fits_alongside_its_row(size, proof.etag(), self.max_cache_bytes)
            && cached_range_window(size, range).is_ok()
        {
            let key = self.cache_key(address, proof.etag());
            let flight = {
                let mut fills = self
                    .range_fills
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(rx) = fills.get(&key) {
                    Err(rx.clone())
                } else {
                    let (sender, rx) = tokio::sync::watch::channel(());
                    fills.insert(key.clone(), rx);
                    Ok(RangeFillTicket {
                        fills: Arc::clone(&self.range_fills),
                        key,
                        _sender: sender,
                    })
                }
            };
            match flight {
                Ok(ticket) => {
                    // A previous leader may have committed between our lookup
                    // and election. Recheck while holding the new ticket.
                    if let Some(hit) = self.ranged_cache_hit(&request, &probe).await? {
                        return Ok(hit);
                    }
                    // Dropping this read cancels queued publication without
                    // cancelling the caller's token or any follower's request.
                    let cancel = cancel
                        .as_ref()
                        .map(CancellationToken::child_token)
                        .unwrap_or_default();
                    let cancel_on_drop = cancel.clone().drop_guard();
                    let result = self
                        .fill_ranged_miss(request, Some(cancel), probe, bound, Arc::new(ticket))
                        .await;
                    if result.is_ok() {
                        // A successful fallback can return a live backend stream.
                        // Its token must still follow the caller, not this future.
                        cancel_on_drop.disarm();
                    }
                    return result;
                }
                Err(mut rx) => {
                    tokio::select! {
                        biased;
                        _ = async {
                            match &cancel {
                                Some(cancel) => cancel.cancelled().await,
                                None => std::future::pending::<()>().await,
                            }
                        } => return Err(Error::new(ErrorCode::Cancelled, "ranged fill wait cancelled")),
                        _ = rx.changed() => {}
                    }
                    if let Some(hit) = self.ranged_cache_hit(&request, &probe).await? {
                        return Ok(hit);
                    }
                    // A failed or abandoned fill leaves this caller's original
                    // ranged request for the backend to satisfy.
                }
            }
        }
        self.read_for_range_fill(request, cancel).await
    }

    /// Observe the backend's validator on both the whole fetch and any ranged fallback.
    async fn read_for_range_fill(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        let address = request.input.address.clone();
        let result = self.inner.read(request, cancel).await?;
        if result_info(&result).is_some_and(lacks_strong_validator) {
            self.route_validators.note_untrusted_validator(&address);
        }
        Ok(result)
    }

    /// Serve a window only from a complete entry proven by a current strong stat.
    async fn ranged_cache_hit(
        &self,
        request: &Request<ReadRequest>,
        probe: &ValidatorProbe,
    ) -> Result<Option<ReadResult>> {
        let address = &request.input.address;
        let options = &request.input.options;
        let range = options.range.as_ref().expect("ranged read dispatch");
        if probe
            .observed_info
            .as_ref()
            .and_then(ProvenValidator::proved)
            .is_some()
            && let Some(etag) = &probe.validator
            && options
                .if_match
                .as_ref()
                .is_none_or(|expected| ProvenValidator::strong_key(expected) == *etag)
            && let Some(lookup) = self.cache.lookup(&self.cache_key(address, etag))?
            && cached_range_window(lookup.entry.size, range).is_ok()
            && let Ok(info) = hit_info(
                address.clone(),
                &lookup.entry,
                etag,
                probe.observed_info.as_ref(),
            )
        {
            if request.extensions.get(READ_TO_BYTES_EXTENSION).is_some() {
                // Pin the full CAS blob until the window read completes.
                let _lease = lookup.lease;
                let bytes = read_cached_range(
                    &lookup.entry.path,
                    lookup.entry.size,
                    range,
                    options.max_bytes,
                )
                .await?;
                return Ok(Some(ReadResult::Bytes { bytes, info }));
            }
            let stream =
                stream_cached_range(&lookup.entry.path, lookup.entry.size, range, lookup.lease)
                    .await?;
            return Ok(Some(ReadResult::Stream { stream, info }));
        }
        Ok(None)
    }

    /// Fetch and commit a complete object before returning the requested window.
    /// The availability fence precedes the read; only a completed body can
    /// publish against it. Streamed bodies retain only the window in memory.
    async fn fill_ranged_miss(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
        probe: ValidatorProbe,
        bound: u64,
        ticket: Arc<RangeFillTicket>,
    ) -> Result<ReadResult> {
        use futures::StreamExt as _;

        let address = &request.input.address;
        let options = &request.input.options;
        let range = options.range.as_ref().expect("ranged fill");
        let to_bytes = request.extensions.get(READ_TO_BYTES_EXTENSION).is_some();
        let snapshot = if probe.snapshot_fence {
            self.snapshot(address).await
        } else {
            None
        };
        let whole = Request {
            extensions: request.extensions.clone(),
            input: ReadRequest {
                address: address.clone(),
                // Pin the version whose stat proved the whole-object bound.
                // The caller's buffer cap applies to the window, not the fill.
                options: ReadOptions {
                    if_match: probe
                        .observed_info
                        .as_ref()
                        .and_then(|info| info.etag.clone()),
                    range: None,
                    max_bytes: None,
                },
            },
        };
        let result = match self.read_for_range_fill(whole, cancel.clone()).await {
            Ok(result) => result,
            Err(error) => {
                self.discard_unused_seed(address, snapshot.as_deref()).await;
                if error.code() == ErrorCode::PreconditionFailed && options.if_match.is_none() {
                    // The internal condition found a replacement. Preserve the
                    // original ranged request rather than fetching it whole.
                    return self.read_for_range_fill(request, cancel).await;
                }
                return Err(error);
            }
        };
        let Some(info) = result_info(&result) else {
            self.discard_unused_seed(address, snapshot.as_deref()).await;
            return self.read_for_range_fill(request, cancel).await;
        };
        let proof = ProvenValidator::proved(info);
        let mut guard = proof.as_ref().map(|proof| {
            let mut guard = ReadGuard::arm(
                &self.cache,
                &self.partition,
                address,
                proof,
                snapshot.as_deref(),
            );
            guard._range_fill = Some(Arc::clone(&ticket));
            guard
        });
        if proof.is_none() {
            self.settle_without_validator(address, Some(info), snapshot.as_deref())
                .await;
        }
        if options
            .if_match
            .as_ref()
            .is_some_and(|expected| info.etag.as_ref() != Some(expected))
        {
            return Err(
                Error::new(ErrorCode::PreconditionFailed, "ranged fill etag mismatch")
                    .with_context(ErrorContext::Identity {
                        new_etag: info.etag.clone(),
                    }),
            );
        }
        let check_cancel = || {
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                Err(Error::new(ErrorCode::Cancelled, "ranged fill cancelled"))
            } else {
                Ok(())
            }
        };
        check_cancel()?;
        // A response may omit its size, but only the same strong validator
        // permits using the stat's size. The complete body must still match.
        let size = info.size.or_else(|| {
            proof.as_ref().and_then(|proof| {
                probe
                    .observed_info
                    .as_ref()
                    .filter(|observed| {
                        ProvenValidator::proved(observed)
                            .is_some_and(|observed| observed.etag() == proof.etag())
                    })
                    .and_then(|observed| observed.size)
            })
        });
        // The fetched response must still be strongly validated and bounded.
        let Some(size) = size.filter(|size| {
            *size <= bound
                && proof.as_ref().is_some_and(|proof| {
                    fits_alongside_its_row(*size, proof.etag(), self.max_cache_bytes)
                })
        }) else {
            drop(guard);
            if let ReadResult::Bytes { bytes, info } = result {
                let (_, window_len) = cached_range_window(bytes.len() as u64, range)?;
                if to_bytes
                    && let Some(cap) = options.max_bytes
                    && window_len > cap
                {
                    return Err(crate::read_helpers::read_bytes_max_bytes_error(cap));
                }
                return Ok(ReadResult::Bytes {
                    bytes: slice_window(&bytes, range)?,
                    info,
                });
            }
            return self.read_for_range_fill(request, cancel).await;
        };
        let (start, window_len) = cached_range_window(size, range)?;
        if to_bytes
            && let Some(cap) = options.max_bytes
            && window_len > cap
        {
            return Err(crate::read_helpers::read_bytes_max_bytes_error(cap));
        }
        let proof = proof.expect("fill requires a strong validator");
        let key = self.cache_key(address, proof.etag());
        match result {
            ReadResult::Bytes {
                mut bytes,
                mut info,
            } => {
                if bytes.len() as u64 != size {
                    return Err(Error::new(ErrorCode::Internal, "ranged fill size mismatch"));
                }
                // Queued behind a busy blocking pool, the put is the
                // publication boundary: a cancelled leader must not publish.
                self.fill_and_publish(
                    address,
                    &proof,
                    &mut bytes,
                    snapshot,
                    &mut guard,
                    cancel.as_ref(),
                )
                .await?;
                info.size = Some(size);
                Ok(ReadResult::Bytes {
                    bytes: slice_window(&bytes, range)?,
                    info,
                })
            }
            ReadResult::Stream {
                mut stream,
                mut info,
            } => {
                let mut put = self.cache.begin_streaming_put(&key, Some(bound)).ok();
                let mut bytes = Vec::new();
                let mut offset = 0u64;
                loop {
                    check_cancel()?;
                    let next = tokio::select! {
                        biased;
                        _ = async {
                            match &cancel {
                                Some(cancel) => cancel.cancelled().await,
                                None => std::future::pending::<()>().await,
                            }
                        } => return Err(Error::new(ErrorCode::Cancelled, "ranged fill cancelled")),
                        next = stream.next() => next,
                    };
                    let Some(chunk) = next else { break };
                    let chunk = chunk?;
                    check_cancel()?;
                    let end = offset
                        .checked_add(chunk.len() as u64)
                        .filter(|end| *end <= size)
                        .ok_or_else(|| {
                            Error::new(ErrorCode::Internal, "ranged fill size mismatch")
                        })?;
                    let from = start.max(offset);
                    let to = (start + window_len).min(end);
                    if from < to {
                        bytes.extend_from_slice(
                            &chunk[(from - offset) as usize..(to - offset) as usize],
                        );
                    }
                    if let Some(staged) = put.as_mut() {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "the range tee writes one stream chunk"
                        )]
                        let failed = staged.write_chunk(&chunk).is_err();
                        if failed {
                            put = None;
                        }
                    }
                    offset = end;
                    if put.is_none() && offset >= start + window_len {
                        break;
                    }
                }
                check_cancel()?;
                if (put.is_some() && offset != size) || bytes.len() as u64 != window_len {
                    return Err(Error::new(ErrorCode::Internal, "ranged fill size mismatch"));
                }
                if let Some(put) = put
                    && put.staged_len() == size
                {
                    let commit_cancel = cancel.clone();
                    let commit_ticket = Arc::clone(&ticket);
                    let validator = proof.stored.clone();
                    let committed = blocking::run(move |pool| {
                        let _ticket = commit_ticket;
                        let staged = put;
                        // Admission to this synchronous commit is the publication
                        // boundary. Cancellation while queued discards staging;
                        // once admitted, the task retains the flight until done.
                        if commit_cancel
                            .as_ref()
                            .is_some_and(CancellationToken::is_cancelled)
                        {
                            return Err(Error::new(ErrorCode::Cancelled, "ranged fill cancelled"));
                        }
                        Ok(pool.commit(staged, &validator).is_ok())
                    })
                    .await
                    .unwrap_or(Ok(false))?;
                    if committed {
                        self.watch_state.note_cached(address);
                        let _ = self
                            .record_latest(address, snapshot, proof.etag(), guard.take())
                            .await;
                    }
                }
                info.size = Some(size);
                Ok(ReadResult::Bytes { bytes, info })
            }
            ReadResult::LocalDelegate(mut local) => {
                let len = delegate_size(&local).await;
                check_cancel()?;
                if len <= bound
                    && len == size
                    && let Some(put) = fill_ranged_delegate(
                        &self.cache,
                        &key,
                        &proof.stored,
                        &local.path,
                        size,
                        cancel.as_ref(),
                        Some(Arc::clone(&ticket)),
                    )
                    .await?
                    && let Some(lease) = put.lease
                {
                    self.watch_state.note_cached(address);
                    let _ = self
                        .record_latest(address, snapshot, proof.etag(), guard.take())
                        .await;
                    local.path = put.entry.path;
                    local.guard = Some(Arc::new(lease) as Arc<dyn Send + Sync>);
                }
                local.info.size = Some(size);
                let stream = stream_cached_range(&local.path, len, range, None).await?;
                // Retain either the cache lease or the original delegate's guard.
                let stream = Box::pin(stream.map(move |chunk| {
                    let _keep_guard = &local.guard;
                    chunk
                }));
                if to_bytes {
                    Ok(ReadResult::Bytes {
                        bytes: buffer_read_stream(stream, options.max_bytes).await?,
                        info: local.info,
                    })
                } else {
                    Ok(ReadResult::Stream {
                        stream,
                        info: local.info,
                    })
                }
            }
            ReadResult::Redirect(_) => unreachable!("redirect handled before validator proof"),
        }
    }

    /// `partition\u{5}canonical_address\0etag`. The `etag` dimension ties
    /// the entry to the object version it was read from. Backend instance IDs
    /// deliberately do not participate: the validator, not a resolved route
    /// identity, is the
    /// cache identity — correct even when routes move between backends.
    fn cache_key(&self, address: &Url, etag: &str) -> String {
        content_cache_key(&self.partition, address, etag)
    }

    fn stat_allows_fallback(&self, code: ErrorCode) -> bool {
        matches!(
            code,
            ErrorCode::Transient
                | ErrorCode::DeadlineExceeded
                | ErrorCode::ResourceExhausted
                | ErrorCode::Internal
                | ErrorCode::BrokerUnavailable
                | ErrorCode::NetworkFilesystemRefused
                | ErrorCode::StateRootUnavailable
                | ErrorCode::RedirectExpired
        ) || (code == ErrorCode::NotFound && self.lost_backing_fallback)
    }

    /// Probe the current whole-object validator through an inner stat carrying
    /// the caller's extensions. Range and pin admission separately require a
    /// successful strong etag observation; weak fallback keys cannot satisfy them.
    ///
    /// A stat **error** is discriminated by shape:
    ///
    /// - **Availability-shaped** (`Transient`, `DeadlineExceeded`,
    ///   `ResourceExhausted`, `Internal`, `BrokerUnavailable`,
    ///   `NetworkFilesystemRefused`, `StateRootUnavailable`,
    ///   `RedirectExpired`) — the backend could not answer freshly at all:
    ///   the last-known-validator index answers,
    ///   preserving availability by serving the last content it proved until a
    ///   mutation through this stack clears it.
    /// - **`NotFound`** — definitive by default (an out-of-band-deleted
    ///   object must stop being served); compositions that opt in via
    ///   `lost_backing_fallback` (the broker's survive-backing-loss
    ///   contract) treat it as lost backing store instead.
    /// - **`Unsupported`** — explicit bypass: a stat-less backend gets no
    ///   validation at all, so index-serving would create stale-until-mutation
    ///   behavior for that whole backend class.
    /// - **`Cancelled`** — propagates: a cancelled stat must not produce a
    ///   read.
    /// - **Everything else** (`PermissionDenied`, the auth/credential
    ///   family, `InvalidArgument`, …) — an answer, not an outage: bypass,
    ///   never the index (a principal the backend refuses must not be served
    ///   partition-shared content).
    ///
    /// Whole-object requests decide cacheability after this probe: an unpinned
    /// request is admitted, and a pinned one requires a matching strong,
    /// nonempty validator from a successful inner stat (`observed_info` is
    /// present). During a stat outage, pinned requests pass through unchanged
    /// without cache lookup or fill, even when the last-known validator matches
    /// the pin. Unpinned whole-object requests retain availability fallback.
    /// On an admitted pinned miss, the backend honours the pin and reports that
    /// same strong etag; fills and availability publication follow the
    /// unconditional paths.
    ///
    /// Watch registration is a separate decision: `registers` records whether
    /// the stat refused the address, regardless of pin admission or validator
    /// presence. Using request shape alone could let a refused caller choose
    /// directories for the credential-free background drain to watch.
    async fn lookup_etag(
        &self,
        extensions: &Extensions,
        address: &Url,
        cancel: Option<CancellationToken>,
    ) -> Result<ValidatorProbe> {
        match self
            .inner
            .stat(
                Request {
                    extensions: extensions.clone(),
                    input: StatRequest {
                        address: address.clone(),
                        options: StatOptions {
                            fields: InfoFields::ETAG | InfoFields::SIZE | InfoFields::MTIME,
                            ..Default::default()
                        },
                    },
                },
                cancel,
            )
            .await
        {
            // Stat and result use the same validator construction.
            Ok(info) => {
                let disproves_fallback = disproves_cached_validator(&info);
                if lacks_strong_validator(&info) {
                    self.route_validators.note_untrusted_validator(address);
                }
                self.settle_without_validator(address, Some(&info), None)
                    .await;
                let validator = ProvenValidator::whole(&info).map(|proof| proof.key);
                Ok(ValidatorProbe {
                    validator,
                    observed_info: Some(info),
                    registers: true,
                    snapshot_fence: !disproves_fallback,
                    untrusted_stat_settled: disproves_fallback,
                    stat_skipped: false,
                })
            }
            Err(error) => match error.code() {
                ErrorCode::Cancelled => Err(error),
                // An outage, not a verdict on the address. `registers` stays
                // true here for the same reason this arm consults the
                // availability index at all: the cache may well hold entries
                // under the directory, and a prefix-wide outage is when their
                // watch matters most. Keying it on a recovered validator instead
                // would refuse to register for a backend that has not yet
                // supplied any usable validator — precisely when a later
                // successful read may need the watch.
                code if self.stat_allows_fallback(code) => Ok(ValidatorProbe {
                    validator: self.last_known_validator(address).await,
                    observed_info: None,
                    registers: true,
                    snapshot_fence: true,
                    untrusted_stat_settled: false,
                    stat_skipped: false,
                }),
                // `NotFound` registers on both arms — the same rule the `stat`
                // pass-through applies, and for the same reason: the metadata
                // layer caches a list-backed negative, and this layer cannot
                // tell one of those from a backend's own.
                ErrorCode::NotFound => Ok(ValidatorProbe {
                    validator: None,
                    observed_info: None,
                    registers: true,
                    snapshot_fence: true,
                    untrusted_stat_settled: false,
                    stat_skipped: false,
                }),
                // A stat-less backend gets no silent staleness: an
                // explicit arm so a future code addition can't reclassify it
                // through the catch-all. It still registers — a capability gap
                // is not a statement about this caller or this address — and a
                // body it goes on to cache registers again at the commit point.
                ErrorCode::Unsupported => Ok(ValidatorProbe {
                    validator: None,
                    observed_info: None,
                    registers: true,
                    snapshot_fence: true,
                    untrusted_stat_settled: false,
                    stat_skipped: false,
                }),
                // The one bucket that does not register: `PermissionDenied`, the
                // auth/credential family and `InvalidArgument` — the codes this
                // function's own classification above calls an answer rather
                // than an outage. The layer below takes `?` on them and caches
                // nothing, so there is no row for a watch to protect, and
                // registering lets a caller the backend refused choose which
                // directories a credential-free background drain subscribes to.
                _ => Ok(ValidatorProbe::silent()),
            },
        }
    }

    /// The availability index's current value for `address`, if any.
    async fn last_known_validator(&self, address: &Url) -> Option<String> {
        last_known_validator_impl(&self.cache, &self.partition, address).await
    }

    /// Record `etag` as the address's newest-fill validator (the availability
    /// fallback the mutation overrides clear), best-effort pruning the
    /// superseded validator's content row: the index remembers the newest
    /// fill, so its previous value names exactly the row a new fill
    /// supersedes — including out-of-band changes — keeping the
    /// validator-keyed cache at ~one content row per address instead of one
    /// per version (eviction remains the backstop when the index itself was
    /// evicted).
    ///
    /// Publishes only if the availability row still holds exactly the bytes
    /// `snapshot` captured at the read's start — so a slow pre-mutation read
    /// can't re-publish a validator a concurrent mutation
    /// ([`Self::clear_latest`] or a write-through publish)
    /// superseded. `snapshot` is `None` when the row could neither be read nor
    /// seeded, which skips the publish rather than leaving it unfenced.
    ///
    /// Best-effort: the availability index answers only while the backend
    /// cannot, so a bookkeeping failure must not fail a read that already
    /// holds valid bytes.
    ///
    /// This is for callers whose fill is a *read*. A write-through uses the
    /// mutation publication path instead.
    async fn record_latest(
        &self,
        address: &Url,
        snapshot: Option<Vec<u8>>,
        etag: &str,
        guard: Option<ReadGuard>,
    ) -> PublishOutcome {
        record_latest_guarded_impl(&self.cache, &self.partition, address, snapshot, etag, guard)
            .await
    }

    /// The address's availability row as of now (see [`snapshot_avail`]).
    async fn snapshot(&self, address: &Url) -> Option<Vec<u8>> {
        snapshot_avail(&self.cache, &self.partition, address).await
    }

    /// Take back a seed no fill will ever publish against.
    ///
    /// [`snapshot_avail`] seeds an absent row, so a read that then proves no
    /// validator — an error, or a backend that names no versions — would leave
    /// a row and a CAS blob behind for a path that was only ever probed.
    ///
    /// Removal is conditional in two ways, and both matter. It only touches a
    /// row that carries **no validator**: a snapshot that names one is a
    /// fallback some earlier fill established, and this read has proved nothing
    /// that supersedes it. And it is a compare-and-swap against the exact bytes
    /// snapshotted, so a mutation or fill that rewrote the row in the meantime
    /// keeps its own state. What is left to remove is therefore either this
    /// read's own seed or a tombstone, and an absent row and a tombstone answer
    /// every lookup alike — the cost is one re-seed on the next read.
    async fn discard_unused_seed(&self, address: &Url, snapshot: Option<&[u8]>) {
        let Some(snapshot) = snapshot else {
            return;
        };
        if parse_avail(snapshot).is_some() {
            return;
        }
        let key = availability_index_key(&self.partition, address);
        let cache = Arc::clone(&self.cache);
        let expected = snapshot.to_vec();
        // Best-effort removal of this exact seed, off the runtime worker.
        let _ =
            tokio::task::spawn_blocking(move || cache.remove_availability(&key, &expected)).await;
    }

    /// A mutation through this stack invalidates the availability fallback
    /// and best-effort reclaims the superseded content row it names. Content
    /// correctness never depends on this — a superseded validator is
    /// unreachable on the strict path by construction.
    async fn clear_latest(&self, address: &Url) -> Result<()> {
        clear_latest_impl(&self.cache, &self.partition, &self.generations, address).await
    }

    /// Clear a fallback superseded by a present, untrusted validator.
    /// An absent row or tombstone needs no write. The swap compares the exact
    /// live row observed so a later publisher wins the race.
    async fn clear_live_fallback(&self, address: &Url) -> Result<bool> {
        clear_live_fallback_impl(&self.cache, &self.partition, &self.generations, address).await
    }

    /// Clear only the read-start fallback, if the result supersedes it.
    async fn clear_superseded_fallback(
        &self,
        address: &Url,
        snapshot: Option<&[u8]>,
        observed: &str,
        stale_under_key: bool,
    ) -> Result<bool> {
        clear_if_superseded(
            &self.cache,
            &self.partition,
            &self.generations,
            address,
            snapshot,
            observed,
            stale_under_key,
        )
        .await
    }

    /// Whether an object of `len` bytes is within the per-object fill cap. A
    /// `None` cap is unbounded. Gates every byte-path fill so an object served
    /// as `Bytes` cannot bypass the cap the stream tee already enforces.
    fn within_object_cap(&self, len: usize, etag: &str) -> bool {
        if self.max_object_bytes.is_some_and(|cap| len as u64 > cap) {
            return false;
        }
        // An object must also fit alongside its own availability row. At the
        // margin the two cannot both survive: the fill evicts the row (the
        // older, smaller candidate), and the publish then compares against a
        // row that is gone and refuses -- so the object is cached and its
        // fallback is silently absent, with every read path reporting success.
        //
        // Ordering does not rescue it. Publishing first was measured during the
        // fence work and did not help: the published row is larger than the
        // seed it replaces, so a fill that would evict one evicts the other,
        // and publish-first additionally opens a window where a validator names
        // content that does not exist yet.
        //
        // Refuse instead. An object the cache cannot serve coherently is better
        // declined than admitted at the cost of an invisible degradation, and
        // declining leaves the budget for objects it can serve.
        // The row's size is exact, not estimated: the etag is the one the
        // completed result reported and the same `String` this fill publishes
        // under, so `encode_avail`'s width is known here. A fixed reserve was
        // wrong in both directions -- it refused small objects on a small
        // budget, and admitted objects whose row was larger than the guess,
        // which is the case it existed to prevent.
        fits_alongside_its_row(len as u64, etag, self.max_cache_bytes)
    }

    /// Shared body of [`Layer::invalidate_cached_subtree`] and the notification
    /// drain's lifecycle sweeps: forward down the chain, then clear this
    /// cache's subtree and log a failed clear. Bottom-up, per the trait doc:
    /// this cache's availability rows settle from stat observations a stale
    /// metadata cache below could answer, so this cache goes clear only after
    /// everything beneath it is.
    ///
    /// `lifecycle` picks the level of the failure line. A caller's own sweep
    /// warns, because it fires once per call. The drain's sweeps run per watch
    /// event and per lapse, so a clear that keeps failing — the cache directory
    /// removed or read-only — would repeat the line under steady write load
    /// with nothing new to say; they log at `debug`, the level the watch event
    /// path's failed clears already use.
    fn sweep_cached_subtree(&self, prefix: &Url, lifecycle: bool) {
        self.in_place_roots.lock().unwrap().clear();
        if let Some(inner) = self.inner_layer() {
            inner.invalidate_cached_subtree(prefix);
        }
        if let Err(error) =
            clear_subtree_impl(&self.cache, &self.partition, &self.generations, prefix)
        {
            // Both entries are infallible, so this is the error's only exit.
            // The generation bump inside has already fenced in-flight tees,
            // but a row the sweep failed to remove has no TTL to expire it.
            //
            // The origin only, and the error's code rather than its message:
            // the shared redaction pass recognizes only some of the secrets a
            // path or query can carry, and a cache error can embed a key that
            // embeds the raw URL.
            if lifecycle {
                tracing::debug!(
                    prefix = %origin_only(prefix),
                    code = ?error.code(),
                    "byte cache failed to clear an invalidated subtree"
                );
            } else {
                tracing::warn!(
                    prefix = %origin_only(prefix),
                    code = ?error.code(),
                    "byte cache failed to clear an invalidated subtree"
                );
            }
        }
    }

    /// A present but unusable validator disproves a prior fallback. An absent
    /// validator without size/mtime says nothing about versions and only leaves
    /// this operation's unused seed to discard. Usable weak identities take the
    /// ordinary result-guarded publication path instead.
    async fn settle_without_validator(
        &self,
        address: &Url,
        reported_info: Option<&ObjectInfo>,
        snapshot: Option<&[u8]>,
    ) {
        if reported_info.is_some_and(disproves_cached_validator) {
            // Best-effort: the op holds a good answer, and an unwritable index
            // must not fail it. A cold/settled untrusted backend has no live
            // fallback to clear, so this performs no cache write. If this op
            // seeded a fence before learning the result was untrusted, take
            // that exact seed back as well.
            let _ = self.clear_live_fallback(address).await;
            self.discard_unused_seed(address, snapshot).await;
        } else {
            self.discard_unused_seed(address, snapshot).await;
        }
    }

    /// Fill the content row for `etag`, publish it as the address's newest
    /// validator, and disarm `guard` if that settled the row -- the whole
    /// buffered-fill sequence, in the one order that is safe.
    ///
    /// Every buffered read arm ends this way and the ordering is subtle enough
    /// that three copies of it were three chances to drift, on exactly the
    /// invariant the guards exist to hold. The arms differ only in the result
    /// shape they build, so that is all they keep.
    ///
    /// Fill first, then publish: a validator must never name content that
    /// failed to land. Refusing to publish is also right when the seed was
    /// evicted by pressure unrelated to this fill, which the publish cannot
    /// distinguish -- at a budget too small to hold the object alongside its
    /// bookkeeping, the seed can be evicted by this very fill. Publishing first
    /// does not rescue that (the published row is larger than the seed it
    /// replaces, and eviction orders by a millisecond-granularity access time,
    /// so which of the two is the victim is timing-dependent at the margin) and
    /// it opens a window where a validator names content that does not exist.
    ///
    /// The insert is idempotent and takes no stampede lock. A fill failure
    /// degrades to serving uncached rather than failing a read the backend has
    /// already answered; the caller's guard clears on the way out, because this
    /// read proved `etag` current and every exit from here must leave the index
    /// no longer naming an older validator.
    ///
    /// `cancel` makes admission to the blocking pool the publication boundary,
    /// as it is for the streamed ranged commit: a caller cancelled while the
    /// put is queued publishes nothing and gets `Cancelled`. Callers that pass
    /// `None` keep the fill best-effort.
    async fn fill_and_publish(
        &self,
        address: &Url,
        proof: &ProvenValidator,
        bytes: &mut Vec<u8>,
        snapshot: Option<Vec<u8>>,
        guard: &mut Option<ReadGuard>,
        cancel: Option<&CancellationToken>,
    ) -> Result<()> {
        let etag = proof.etag();
        if proof
            .implicit_size
            .is_some_and(|size| size != bytes.len() as u64)
            || !self.within_object_cap(bytes.len(), etag)
        {
            // This fill cannot be retained, and the index may
            // still name an older one. The guard clears it.
            return Ok(());
        }
        let cache = Arc::clone(&self.cache);
        let key = self.cache_key(address, etag);
        let validator = proof.stored.clone();
        // Shared, not moved: a job that panics or never runs must not take
        // the bytes the backend already answered with.
        let body = Arc::new(std::mem::take(bytes));
        let job_body = Arc::clone(&body);
        let read_guard = guard.take();
        let cancel = cancel.cloned();
        let registration = self
            .watch_state
            .watches()
            .then(|| (self.watch_state.registrar(), address.clone()));
        let filled = blocking::run_abortable(move |pool| {
            if cancel.as_ref().is_some_and(CancellationToken::is_cancelled) {
                // The guard drops here and clears the row.
                return None;
            }
            let stored = pool.put(&cache, &key, &job_body, &validator).is_ok();
            // An admitted put can commit after its waiting read is dropped.
            // Keep scope registration with that commit: a read that skipped
            // the validator stat has not registered this directory on entry.
            if stored && let Some((registrar, address)) = registration {
                registrar.note_cached(&address);
            }
            Some((stored, read_guard))
        })
        .await;
        *bytes = Arc::try_unwrap(body).unwrap_or_else(|body| body.as_ref().clone());
        let stored = match filled {
            Ok(Some((stored, read_guard))) => {
                *guard = read_guard;
                stored
            }
            Ok(None) => return Err(Error::new(ErrorCode::Cancelled, "cache fill cancelled")),
            Err(error) => {
                // The failed job dropped the guard, which cleared the row.
                tracing::warn!(
                    address = %trace_address(address),
                    %error,
                    "byte cache fill job failed; serving the read uncached"
                );
                return Ok(());
            }
        };
        if !stored {
            return Ok(());
        }
        let guard = guard.take();
        let _ = self.record_latest(address, snapshot, etag, guard).await;
        Ok(())
    }

    async fn spool_delegate(
        &self,
        address: &Url,
        proof: &ProvenValidator,
        local: &mut LocalDelegate,
        guard: Option<ReadGuard>,
    ) -> (Result<ovstorage_cache::ByteCachePut>, Option<ReadGuard>) {
        let cache = Arc::clone(&self.cache);
        let key = self.cache_key(address, proof.etag());
        let expected_size = proof.implicit_size;
        let validator = proof.stored.clone();
        let path = local.path.clone();
        // The final source pin can unlink a full-size staging file.
        local.guard = local.guard.take().map(blocking::source_pin);
        // Both pins must survive an in-flight spool even if the caller drops:
        // the source stays readable, and availability cleanup cannot race
        // the copy's publication while it holds the index write lock.
        let source_guard = local.guard.clone();
        let registration = self
            .watch_state
            .watches()
            .then(|| (self.watch_state.registrar(), address.clone()));
        blocking::run_abortable(move |pool| {
            let _source_guard = source_guard;
            let put = pool.put_path_and_lease(&cache, &key, &path, expected_size, &validator);
            // As in `fill_and_publish`: an admitted spool can commit after its
            // waiting `materialize` or warm is dropped, and a read that skipped
            // the validator stat registered nothing on entry. Only a leased
            // spool is ever handed out or published, so register exactly that.
            if let Ok(ovstorage_cache::ByteCachePut { lease: Some(_), .. }) = &put
                && let Some((registrar, address)) = registration
            {
                registrar.note_cached(&address);
            }
            (put, guard)
        })
        .await
        .unwrap_or_else(|error| (Err(blocking::join_error(error)), None))
    }

    /// Warm the byte cache from a brokered `LocalDelegate` without loading the
    /// object into memory: the delegate size is checked against
    /// `max_object_bytes` **pre-read**, and within the cap the file is spooled
    /// into the CAS via `put_path_and_lease` (streamed, no whole-file `Vec`).
    /// The returned delegate points at the leased CAS copy (so a later read
    /// survives backing-store loss), and the
    /// fill is recorded as the address's newest validator. An object with no
    /// etag, one over the cap, or a cache-write failure passes the original
    /// delegate through uncached.
    /// `snapshot` is the caller's availability row captured BEFORE the read
    /// that produced `local` — threaded in (not recaptured) so the fence covers
    /// a `clear_latest` landing during the delegate fetch / CAS copy.
    ///
    /// `guard` is the caller's, moved in rather than re-armed. Exactly one
    /// guard may govern a row: a second one armed here would be disarmed by
    /// this function's publish while the caller's stayed armed, and the
    /// caller's drop would then clear the row this warm had just published —
    /// leaving the CAS body cached but unreachable through the fallback that
    /// warming exists to provide.
    async fn warm_delegate(
        &self,
        address: &Url,
        mut local: LocalDelegate,
        proof: &ProvenValidator,
        snapshot: Option<Vec<u8>>,
        guard: ReadGuard,
    ) -> Result<ReadResult> {
        let etag = proof.etag().to_string();
        // The delegate is a completed read, so from here every exit that does
        // not reach the publish clears: over-cap, an unleased spool and a
        // failed spool all leave the index naming a validator this read
        // superseded.
        if let Some(cap) = self.max_object_bytes
            && delegate_size(&local).await > cap
        {
            // Over-cap: the current validator can't be retained, so the
            // availability index must not keep naming an older, now-superseded
            // one. The guard clears on the way out.
            return Ok(ReadResult::LocalDelegate(local));
        }
        let (put, guard) = self
            .spool_delegate(address, proof, &mut local, Some(guard))
            .await;
        match put {
            // Only swap in the leased CAS copy when a real lease was minted: a
            // guard-less delegate at `put.entry.path` can be evicted the instant
            // it is published (e.g. an object larger than the cache budget),
            // leaving the returned path stale. Without a lease, hand back the
            // original delegate and skip the availability index.
            Ok(put) => match put.lease {
                Some(lease) => {
                    // Best-effort index write: a perfectly good delegate is in
                    // hand, so an index failure must not fail the read. The
                    // fence uses the caller's PRE-read `snapshot`. This sits
                    // inside the lease arm because only a leased spool may be
                    // published at all -- the lease is the evidence.
                    let _ = self.record_latest(address, snapshot, &etag, guard).await;
                    // `spool_delegate` registered the committed body's scope
                    // inside its job, so a dropped caller cannot skip it.
                    Ok(ReadResult::LocalDelegate(LocalDelegate {
                        path: put.entry.path,
                        info: local.info,
                        guard: Some(Arc::new(lease) as Arc<dyn Send + Sync>),
                    }))
                }
                // No lease minted, so nothing may be published; the guard
                // clears the row this read superseded.
                None => Ok(ReadResult::LocalDelegate(local)),
            },
            // The spool failed; the guard clears, as in the over-cap branch.
            Err(_) => Ok(ReadResult::LocalDelegate(local)),
        }
    }

    /// Streamed write-through: tee the request's `Body::Stream` into the cache
    /// as the inner write drains it, committing the teed body under the write
    /// result's new strong validator on clean completion. `use_write_stream`
    /// selects the inner slot (`write_stream` vs `write`).
    ///
    /// Mirrors the read stream tee: the body spools chunk-by-chunk into a cache
    /// staging file capped by `max_object_bytes` (never held whole in memory); a
    /// cap breach or a body error abandons the fill (the write's body streams on
    /// intact), and a commit lands only when the whole body flowed through
    /// (`reached_eof`), the write result carried a strong validator, the staged
    /// length matched the result's declared size, and the address was not
    /// mutated since the tee started (the write registers against the
    /// generations map exactly as the read tee and other mutation paths do). A
    /// write the tee could not fully observe — cache unavailable, backend that
    /// did not drain the body, cap breach, or missing/untrusted validator —
    /// invalidates the address instead, so the availability index never keeps
    /// naming the pre-write validator. The commit is off-runtime (`sync_all` +
    /// CAS publication + SQLite publish), matching the read tee.
    async fn streamed_write_through(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
        use_write_stream: bool,
    ) -> Result<WriteResult> {
        let address = request.input.address.clone();
        let Body::Stream(stream) =
            std::mem::replace(&mut request.input.body, Body::Bytes(Vec::new()))
        else {
            unreachable!("streamed_write_through is only entered for a Body::Stream");
        };
        // Mutation discipline, armed before anything can reach the backend.
        // Both branches below call it -- the degraded one included -- so the
        // guard has to cover the whole function, not just the tee'd path.
        // Arming earlier only ever widens what a failure clears, so it cannot
        // regress the fast path.
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        // Stage under a provisional key — the validator is only known from the
        // write result, and `StreamingPut::commit_to` retargets to the real key
        // at commit. A cache that cannot open a streaming fill degrades to an
        // uncached write that invalidates the address. That is not only the
        // read-only case: `begin_streaming_put` also refuses when the shared
        // streaming fill-slot budget is exhausted, which is ordinary load on a
        // perfectly healthy cache with a fully populated index.
        let put = match self.cache.begin_streaming_put(
            &self.cache_key(&address, PROVISIONAL_WRITE_ETAG),
            self.max_object_bytes,
        ) {
            Ok(put) => put,
            Err(_) => {
                request.input.body = Body::Stream(stream);
                let result = self
                    .dispatch_inner_write(request, cancel, use_write_stream)
                    .await?;
                self.clear_latest(&address).await?;
                guard.disarm(None);
                return Ok(result);
            }
        };
        // As in the buffered path: the availability row as it stood before the
        // backend write is what this tee's publish is fenced on.
        let snapshot = self.snapshot(&address).await;
        // Register this write tee against the address's generation slot for the
        // duration of the inner write, capturing the start generation so a
        // *concurrent* mutation that lands mid-write invalidates the late commit.
        // Dropped on every terminal path, keeping the map bounded.
        let (registration, start_generation) =
            TeeRegistration::register(self.generations.clone(), &address).await;
        let shared = Arc::new(Mutex::new(WriteTeeState {
            put: Some(put),
            reached_eof: false,
            aborted: false,
        }));
        request.input.body = Body::Stream(write_tee_body(stream, Arc::clone(&shared)));
        let result = self
            .dispatch_inner_write(request, cancel, use_write_stream)
            .await;
        // Reclaim the tee state regardless of the write outcome.
        let (put, reached_eof, aborted) = {
            let mut state = shared.lock().expect("write-tee state lock poisoned");
            (state.put.take(), state.reached_eof, state.aborted)
        };
        let result = match result {
            Ok(result) => result,
            // The write failed. Whether it landed is unknowable from here, so
            // the guard clears on the way out; dropping `put` and the
            // registration discards the staging file.
            Err(error) => {
                drop(put);
                drop(registration);
                return Err(error);
            }
        };
        // Commit only a fully-observed, still-current, strong-validator fill
        // (commit-only-on-complete). `registration.current()` is read BEFORE the
        // commit-time bump below, so the write's own mutation bump never fails
        // its own check.
        // `ProvenValidator`, not the raw etag: an empty one keys a content row
        // no lookup can ever match (the lookup refuses it for the same reason),
        // so committing under it stores bytes nothing can read and nothing
        // evicts. Same rule, same type, as every other fill site.
        let commit = match (put, ProvenValidator::proved(&result.info)) {
            (Some(put), Some(proof))
                if reached_eof
                    && !aborted
                    && result.info.size.is_none_or(|size| put.staged_len() == size)
                    && registration.current() == start_generation =>
            {
                let key = self.cache_key(&address, proof.etag());
                let validator = proof.stored.clone();
                let committed =
                    blocking::run(move |pool| pool.commit_to(put, &key, &validator).is_ok())
                        .await
                        .unwrap_or(false);
                committed.then(|| proof.etag().to_string())
            }
            // Not committable: discard the staging file (drop removes it).
            (put, _) => {
                drop(put);
                None
            }
        };
        let published = commit.clone();
        match commit {
            Some(etag) => {
                self.finalize_committed_tee(
                    &address,
                    snapshot,
                    &etag,
                    &registration,
                    start_generation,
                )
                .await?;
            }
            // Nothing provable to cache — invalidate (also bumps concurrent read
            // tees, since the object still mutated).
            None => self.clear_latest(&address).await?,
        }
        // The validator this write published, if it published one.
        guard.disarm(published.as_deref());
        drop(registration);
        Ok(result)
    }

    /// Buffered write-through without a second whole-body allocation. The
    /// caller's `Vec` is borrowed once into a staging fill before ownership is
    /// handed to the inner layer, preserving `Body::Bytes` semantics across
    /// plugin boundaries while retaining an independent on-disk copy for the
    /// post-write cache commit.
    async fn buffered_write_through(
        &self,
        mut request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        let address = request.input.address.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        let mut put = match self.cache.begin_streaming_put(
            &self.cache_key(&address, PROVISIONAL_WRITE_ETAG),
            self.max_object_bytes,
        ) {
            Ok(put) => put,
            Err(_) => {
                let result = self.inner.write(request, cancel).await?;
                self.clear_latest(&address).await?;
                guard.disarm(None);
                return Ok(result);
            }
        };
        let snapshot = self.snapshot(&address).await;
        let (registration, start_generation) =
            TeeRegistration::register(self.generations.clone(), &address).await;
        let Body::Bytes(bytes) = &mut request.input.body else {
            unreachable!("buffered_write_through is only entered for Body::Bytes");
        };
        let body = std::mem::take(bytes);
        let (staged, body) = blocking::run_abortable(move |pool| {
            let staged = pool.write_body(&mut put, &body).is_ok().then_some(put);
            (staged, body)
        })
        .await
        .map_err(blocking::join_error)?;
        *bytes = body;
        let Some(put) = staged else {
            drop(registration);
            let result = self.inner.write(request, cancel).await?;
            self.clear_latest(&address).await?;
            guard.disarm(None);
            return Ok(result);
        };

        let result = self.inner.write(request, cancel).await;
        let result = match result {
            Ok(result) => result,
            Err(error) => {
                drop(put);
                drop(registration);
                return Err(error);
            }
        };
        let commit = match ProvenValidator::proved(&result.info) {
            Some(proof) if registration.current() == start_generation => {
                let key = self.cache_key(&address, proof.etag());
                let validator = proof.stored.clone();
                let committed =
                    blocking::run(move |pool| pool.commit_to(put, &key, &validator).is_ok())
                        .await
                        .unwrap_or(false);
                committed.then(|| proof.etag().to_string())
            }
            _ => {
                drop(put);
                None
            }
        };
        let published = commit.clone();
        match commit {
            Some(etag) => {
                self.finalize_committed_tee(
                    &address,
                    snapshot,
                    &etag,
                    &registration,
                    start_generation,
                )
                .await?;
            }
            None => self.clear_latest(&address).await?,
        }
        guard.disarm(published.as_deref());
        drop(registration);
        Ok(result)
    }

    /// Publish (or discard) a committed streamed write-through tee's row,
    /// re-checking the mutation generation AFTER the off-runtime commit
    /// (`spawn_blocking` sync_all + CAS publication + SQLite publish) and around the
    /// availability publish. The pre-commit guard in
    /// [`Self::streamed_write_through`] only covers the file commit; a concurrent
    /// delete or newer write that bumps/clears the generation *during* the commit
    /// window must still win. Publishing this now-stale tee's row and validator
    /// would overwrite the mutation's [`Self::clear_latest`] and, under the
    /// lost-backing fallback, resurrect superseded/deleted content — the exact
    /// class the guard exists to prevent. The re-check reads against
    /// `start_generation` (the pre-commit snapshot, captured before this write's
    /// own mutation bump below), so the write never invalidates itself.
    async fn finalize_committed_tee(
        &self,
        address: &Url,
        snapshot: Option<Vec<u8>>,
        etag: &str,
        registration: &TeeRegistration,
        start_generation: u64,
    ) -> Result<()> {
        let current_generation = registration.current();
        if current_generation == start_generation {
            // Resume validation before the write's fallback becomes visible.
            self.route_validators.mark_strong(address);
        }
        let outcome = finalize_committed_tee_impl(
            &self.cache,
            &self.partition,
            &self.generations,
            address,
            TeeCommit {
                snapshot,
                etag,
                current_generation,
                start_generation,
            },
        )
        .await;
        // Both write-through paths reach here with a body already committed, so
        // this is a commit point like the read-side ones: a caller that only
        // ever writes fills the byte cache for every object it stores, and
        // without this none of those directories is watched. Gated on the same
        // condition the publish is, because the other branch of that call is a
        // DISCARD — the address moved under the write, so the row is removed and
        // the cache is left holding nothing to watch.
        if current_generation == start_generation {
            self.watch_state.note_cached(address);
        }
        outcome
    }

    /// Dispatch to the inner `write_stream` or `write` slot — the streamed
    /// write-through tee drives whichever slot the caller entered on.
    async fn dispatch_inner_write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
        use_write_stream: bool,
    ) -> Result<WriteResult> {
        if use_write_stream {
            self.inner.write_stream(request, cancel).await
        } else {
            self.inner.write(request, cancel).await
        }
    }
}

/// On-disk size of a delegate for the pre-read cap check: the real file length
/// (accurate and cheap) with the delegate's declared `info.size` as a fallback.
async fn delegate_size(local: &LocalDelegate) -> u64 {
    match tokio::fs::metadata(&local.path).await {
        Ok(meta) => meta.len(),
        Err(_) => local.info.size.unwrap_or(0),
    }
}

/// Content key: partition, current namespace, address, NUL, validator key.
/// Validator kinds are disjoint: strong etags (escaped if NUL-prefixed),
/// NUL-W weak etags, and NUL-M size/whole-second mtime. The namespace is distinct
/// from strong-only consumers so they cannot mistake a weak key for an etag.
fn content_cache_key(partition: &str, address: &Url, etag: &str) -> String {
    format!("{}{address}\0{etag}", content_prefix(partition))
}

/// Availability rows in namespace 6 name the same typed validator keys as
/// content rows in namespace 5. Older consumers use different namespaces and
/// cannot interpret weak identities as strong etags.
/// The cache format contract in the maintainer docs binds this namespace for every patch.
fn availability_prefix(partition: &str) -> String {
    format!("{partition}\u{6}")
}

fn availability_index_key(partition: &str, address: &Url) -> String {
    format!("{}{address}", availability_prefix(partition))
}

/// Key prefixes of the abandoned availability-index namespaces.
fn legacy_availability_prefixes(partition: &str) -> [String; 3] {
    [
        format!("{partition}\u{1}"),
        format!("{partition}\u{2}"),
        format!("{partition}\u{4}"),
    ]
}

/// Drop every row left under the abandoned availability-index and content-key
/// namespaces. Runs once per wrapper construction.
///
/// # Why the bodies go too
///
/// A legacy availability row is the only record of which validator a legacy
/// body was filled under, and it is in an encoding this build refuses to
/// interpret — see [`availability_index_key`]. So the validator cannot be
/// recovered to prune that body precisely: removing the row destroys the last
/// pointer to it. Independently, every body in the pre-strength `\0` content
/// namespace is untrusted because its key carries no strength evidence. The
/// whole old content namespace is therefore unreachable and reclaimable,
/// including rows whose availability pointer was already evicted.
///
/// The cost is one cold start for a cache written before typed whole-object
/// validator keys. The alternative — keeping bodies whose reclaim pointer has been
/// destroyed — is the leak this whole change exists to close.
///
/// # Why this needs no migration marker
///
/// The namespaces themselves distinguish legacy from current state, so no
/// migration marker is needed. The content flush runs FIRST for crash-safety:
/// interrupted between the two, legacy availability rows survive and the next
/// construction repeats the migration (by then a no-op on content). The other
/// order would strand exactly what this exists to reclaim.
///
/// Best-effort throughout — a read-only cache cannot remove, and failing to
/// reclaim dead rows must not fail the build.
fn sweep_legacy_cache_rows(cache: &Cache, partition: &str) {
    let legacy_availability = legacy_availability_prefixes(partition);
    let legacy_content = [
        legacy_content_prefix(partition),
        format!("{partition}\u{3}"),
    ];
    let has_legacy_availability = legacy_availability
        .iter()
        .any(|prefix| cache.has_any_with_prefix(prefix).unwrap_or(false));
    let has_legacy_content = legacy_content
        .iter()
        .any(|prefix| cache.has_any_with_prefix(prefix).unwrap_or(false));
    if !has_legacy_availability && !has_legacy_content {
        return;
    }
    for prefix in legacy_content {
        let _ = cache.remove_prefix(&prefix);
    }
    for prefix in legacy_availability {
        let _ = cache.remove_prefix(&prefix);
    }
}

/// Key prefix of current content rows, disjoint from all availability namespaces.
/// The cache format contract in the maintainer docs binds this namespace for every patch.
fn content_prefix(partition: &str) -> String {
    format!("{partition}\u{5}")
}

/// Key prefix of the pre-strength content namespace. Rows here may have been
/// admitted under weak or undeclared validators, so current lookups never use
/// this prefix.
fn legacy_content_prefix(partition: &str) -> String {
    format!("{partition}\0")
}

/// Encoding version of an availability row (version byte, nonce, validator key).
/// The namespace separates the validator policy from older consumers.
const AVAIL_VERSION: u8 = 2;

/// Width of the publication nonce.
const AVAIL_NONCE_LEN: usize = 16;

/// Version byte + nonce.
const AVAIL_HEADER_LEN: usize = 1 + AVAIL_NONCE_LEN;

/// Whether `len` bytes fit in `budget` alongside the availability row a fill
/// under `etag` publishes. Extracted from [`ByteCacheWrapper::within_object_cap`]
/// so the arithmetic is testable on its own: the whole point is that the row's
/// width tracks the etag rather than a fixed reserve, and an end-to-end test
/// cannot tell the two apart -- at a budget tight enough to matter, eviction
/// produces the same observable miss whatever the admission check decided.
fn fits_alongside_its_row(len: u64, etag: &str, budget: Option<u64>) -> bool {
    let row = (AVAIL_HEADER_LEN + etag.len()) as u64;
    budget.is_none_or(|budget| len + row <= budget)
}

/// Attempts a read-modify-write loop makes before giving up. Every iteration
/// re-reads the row, so an uncontended swap lands on the first pass and a
/// contended one on the second; exhausting the budget means the row is not
/// converging, and the caller is better served by an unconditional removal than
/// by spinning against it.
const AVAIL_CAS_ATTEMPTS: usize = 8;

/// An availability row is `version || nonce (16 bytes) || etag (UTF-8)`. An
/// empty etag is a **tombstone** — the address has no current validator.
/// Every nonempty row is published from a [`ProvenValidator`], so its etag is
/// strong by construction and the declaration does not need persisted bytes.
///
/// `nonce` is fresh random on every write of the row and carries no ordering;
/// its only job is to make the row's bytes **non-reusable**, so that "the row
/// holds exactly the bytes I saw when my read began" is a sound proof that no
/// mutation touched this address in between. Every mutation through this stack
/// rewrites the row ([`clear_latest_impl`] to a tombstone, a write-through's
/// [`publish_mutation_impl`] to the new validator), and a read-path fill
/// publishes only by [`Cache::compare_and_put`] against the exact bytes it
/// snapshotted at read start. That makes the fence total over the ways the row
/// can move underneath a slow read:
///
/// - a mutation rewrites it — the bytes differ, the swap refuses;
/// - size-pressure eviction or a subtree `remove_prefix` deletes it — the row
///   is absent where the snapshot was present, the swap refuses;
/// - delete/re-upload/delete cycles restore a row of the *same shape* — the
///   nonce differs, the swap refuses. A monotonic epoch would not survive this
///   last one, because deleting the row resets any per-address counter.
///
/// A counter would need durable, non-evictable storage to be non-reusable; a
/// random nonce is non-reusable with no persisted state at all.
///
/// Note: a legitimately-empty backend etag (`""`) encodes identically to a
/// tombstone, so `last_known_validator` reports no validator for it. This is
/// harmless — an empty etag is not a usable validator (the strict
/// validator-keyed path can't lookup under it either), so treating it as
/// "no fallback" is the safe outcome, not a lost cache entry.
fn encode_avail(etag: &str) -> Vec<u8> {
    let mut value = Vec::with_capacity(AVAIL_HEADER_LEN + etag.len());
    value.push(AVAIL_VERSION);
    let mut nonce = [0u8; AVAIL_NONCE_LEN];
    rand::Rng::fill(&mut rand::thread_rng(), &mut nonce);
    value.extend_from_slice(&nonce);
    value.extend_from_slice(etag.as_bytes());
    value
}

/// The validator an availability row names. A row of an unrecognized version, a
/// short row, or a tombstone yields `None`.
fn parse_avail(bytes: &[u8]) -> Option<String> {
    if bytes.len() < AVAIL_HEADER_LEN || bytes[0] != AVAIL_VERSION {
        return None;
    }
    let etag = &bytes[AVAIL_HEADER_LEN..];
    if etag.is_empty() {
        return None;
    }
    String::from_utf8(etag.to_vec()).ok()
}

fn trace_address(address: &Url) -> String {
    ovstorage_cache::metadata::redacted_key_address(address.as_str())
}

/// The availability row's raw bytes and the validator they name.
///
/// Clears an address's availability row on drop unless disarmed.
///
/// The invariant is global — the availability row must never name a validator
/// the backend has superseded — but every enforcement point is local, and the
/// idiomatic Rust for a fallible step (`?`) is an early return. The language's
/// easy path is therefore exactly the defect: a step that returns early
/// silently skips the invalidation the success path performs. Arming a guard
/// makes the invalidation happen on `?`, on `return`, on `break` and on
/// panic-unwind, so the omission stops being expressible.
///
/// Removal is the safe direction in every case: an absent row names no
/// validator and matches no snapshot, so a spurious clear costs a fallback
/// entry and can never serve superseded bytes.
struct AvailabilityClear {
    cache: Arc<AvailabilityCache>,
    key: String,
    /// The address these diagnostics name, redacted. The index key embeds the
    /// raw URL, and a URL can carry userinfo or signed-URL credentials, so the
    /// key itself must not reach a log line -- see [`trace_address`].
    address: String,
    /// The content row the row being cleared was the only pointer to, if the
    /// arming caller knew of one.
    ///
    /// Clearing the availability row and stopping there strands that content
    /// row: it is keyed by a validator no future read will look up, so the
    /// strict path can never reach it, and a cache with no size budget never
    /// evicts it. Every clear therefore reclaims the body its own clear made
    /// unreachable, on the abandoned paths as much as the explicit ones.
    superseded_content_key: Option<String>,
    armed: bool,
}

impl AvailabilityClear {
    fn new(cache: &Arc<AvailabilityCache>, partition: &str, address: &Url) -> Self {
        Self {
            cache: Arc::clone(cache),
            key: availability_index_key(partition, address),
            address: trace_address(address),
            superseded_content_key: None,
            armed: true,
        }
    }
}

/// Reclaims a content row if a blocking clear unwinds before doing so itself.
///
/// [`clear_latest_impl`] tombstones the availability row and then reclaims the
/// body that row was the only pointer to. Those two run in one detached
/// blocking task: cancelling the async caller does not drop this guard or skip
/// the reclaim after a landed tombstone.
///
/// The guard remains for panic-unwind inside that task. The two interrupted
/// states are not symmetric, and it picks the recoverable one: an absent body
/// under a row that still names it costs the next read a miss and a re-fetch,
/// where a live body under no row is unreachable forever.
///
/// Firing spuriously is therefore cheap by construction -- if the swap never
/// landed, this deletes a body the row still names, which is that same
/// recoverable miss.
struct ContentReclaim {
    cache: Arc<Cache>,
    key: Option<String>,
    /// The address the reclaimed body belongs to, REDACTED, for the drop
    /// diagnostic.
    ///
    /// The content key is `{partition}\u{5}{address}\0{etag}` and embeds the raw
    /// `Url`, so logging the key would publish userinfo and signed-URL
    /// credentials -- the same reason `AvailabilityClear` carries a redacted
    /// address rather than its own key.
    address: String,
}

impl ContentReclaim {
    fn arm(cache: &Arc<Cache>, address: &Url, key: Option<String>) -> Self {
        Self {
            cache: Arc::clone(cache),
            key,
            address: trace_address(address),
        }
    }

    /// Reclaim now, on the path that owns the decision, and stand down.
    fn reclaim(&mut self) {
        if let Some(key) = self.key.take() {
            let _ = self.cache.remove_index(&key);
        }
    }

    /// The swap did not land, so the row still names this body and the caller
    /// is about to try again with whatever it names next.
    fn stand_down(&mut self) {
        self.key = None;
    }
}

impl Drop for ContentReclaim {
    fn drop(&mut self) {
        // Synchronous and infallible-by-swallowing, for the reasons spelled out
        // on `AvailabilityClear::drop`: this can run during unwind, so it must
        // not panic, and handing it to a detached task would trade a bounded
        // stall for a reclaim that may silently never run.
        //
        // Logged for the same reason that drop logs its own removals, and with
        // more cause: a failure here -- busy-timeout exhaustion under
        // cross-process contention, an I/O fault on the blob unlink -- strands
        // the body permanently, which is the exact outcome this guard exists to
        // prevent. Swallowing it silently would make the one case worth knowing
        // about indistinguishable from success.
        if let Some(key) = self.key.take()
            && let Err(error) = self.cache.remove_index(&key)
        {
            // The redacted address, never `key`: the key embeds the raw URL.
            tracing::debug!(
                address = %self.address,
                error.message = %error.message(),
                "an interrupted clear could not reclaim the body it made unreachable",
            );
        }
    }
}

impl Drop for AvailabilityClear {
    /// # Why this does blocking I/O, deliberately
    ///
    /// `remove_index` takes a blocking mutex, runs a handful of SQLite
    /// statements and may unlink a file, and this runs on a runtime worker —
    /// including when an async caller is cancelled and a read stream tee is
    /// dropped mid-flight. That is a considered trade, not an oversight:
    ///
    /// - **It is synchronous because it must survive unwind.** `Drop` can run
    ///   while a panic unwinds. Handing the work to `spawn_blocking` would make
    ///   it a detached task whose failure nobody observes, trading a bounded
    ///   stall for an invalidation that may silently never run — which is the
    ///   defect class this guard exists to eliminate. An invalidation that
    ///   might not happen is worth less than one that blocks.
    /// - **The 5s figure is a ceiling, not a cost.** It is the `busy_timeout`
    ///   reached only under cross-process contention on one state root.
    ///   Uncontended, this is a mutex acquisition and a few statements.
    /// - **It only fires on the abandoned path.** A drained tee and a completed
    ///   fill both disarm first, so no success path pays anything.
    ///
    /// If measurement ever shows this mattering, the answer is a bounded async
    /// cleanup queue whose failures are observable — not fire-and-forget.
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // Every failure here is swallowed. `Drop` can run during unwind, where
        // a panic aborts the process, so this must not be able to panic: the
        // whole `remove_index` call tree returns `Result` and unwraps no lock.
        // Keep it that way. Losing a clear costs a fallback entry; aborting
        // the process does not compare.
        if let Err(error) = self.cache.remove_index(&self.key) {
            tracing::debug!(
                address = self.address,
                error = %error,
                "byte cache could not clear an availability row on an unwound path"
            );
        }
        // Reclaim the body that row was the only pointer to. Best-effort for
        // the same reason the clear is: losing it costs disk, and a `Drop` that
        // can panic during unwind costs the process.
        if let Some(content) = &self.superseded_content_key
            && let Err(error) = self.cache.remove_index(content)
        {
            tracing::debug!(
                address = self.address,
                error = %error,
                "byte cache could not reclaim a superseded body on an unwound path"
            );
        }
    }
}

/// Invalidates `address` unless the mutation path reaches its own explicit
/// publish or clear. **Armed BEFORE the backend op.**
///
/// A failed backend mutation is ambiguous: a timeout can arrive after the
/// server has already committed, and that case is indistinguishable from a
/// clean refusal without per-backend knowledge this layer does not have. So a
/// failed mutation invalidates rather than assuming nothing happened. The
/// price is one lost fallback entry per failed mutation; the alternative is
/// serving a body the backend has already replaced. Do not "optimize" this by
/// disarming on error codes that look clean — that is the exact case the
/// ambiguity argument covers.
///
/// # Disarming without publishing or clearing
///
/// There is a third case, and it is deliberate: a step that returns
/// successfully having changed nothing at the backend. Such a step must disarm
/// without publishing and without clearing, because the row's existing
/// contents are still **accurate** — clearing would discard a correct fallback
/// entry, and publishing would name a validator that does not exist yet.
///
/// The only site is [`WriteStep::Redirects`] from `continue_write`. A
/// mid-flight redirect batch means the transfer is still in progress: its
/// parts have been uploaded but the object is not visible at the backend, so
/// the pre-write validator is still the current one and the body it names is
/// still worth keeping. `arm` has already cleared the availability row by this
/// point, so this exit restores it (see [`MutationGuard::disarm_unchanged`]):
/// preserving the body without the row that names it would keep bytes nothing
/// can reach.
///
/// This rests on a contract, not on luck — see [`WriteStep::Redirects`]'s
/// documentation. A backend that made partial content observable at a redirect
/// step would break it, and that site would have to clear rather than disarm.
/// Note that no shipping backend exercises this today: S3 emits all parts in
/// one batch, so its `continue_write` returns `Done`, and Azure commits and
/// returns `Done` too. The only producers are the test plugin and probes, so
/// the discipline is contract-enforced rather than production-exercised.
struct MutationGuard {
    clear: AvailabilityClear,
    /// The validator this mutation supersedes, and the content row holding its
    /// body — read out of the availability row *before* the write-ahead clear,
    /// because that row is the only record of either.
    ///
    /// Nothing else can recover it. The content row is keyed by an etag no
    /// future read will look up, so it is invisible to the strict path, and an
    /// unbudgeted cache never evicts it. Reclaiming it is therefore this
    /// guard's job and only this guard's job.
    superseded: Option<(String, String)>,
    /// A redirect may restore its validator only while its own empty row survives.
    restore_marker: Option<Vec<u8>>,
}

impl MutationGuard {
    /// Arm the guard **and clear the row immediately** — write-ahead
    /// invalidation.
    ///
    /// Clearing after the backend call, however promptly, leaves an interval in
    /// which the object has changed and the index has not. Nothing in process
    /// closes that interval: a SIGKILL, an OOM kill or a container eviction
    /// inside it leaves the row naming a superseded validator with that
    /// validator's body still cached, and nothing repairs it until the address
    /// is next written, watched, or evicted. On a cache with no size budget
    /// that is indefinite.
    ///
    /// Clearing first removes the interval rather than shrinking it. From this
    /// point the row either names nothing or names something the backend
    /// actually has, at every instant, including instants the process does not
    /// survive.
    ///
    /// The cost is availability, never staleness: the address has no fallback
    /// from here until the operation publishes one, so a backing-store outage
    /// overlapping a long streamed write finds nothing to serve. That is the
    /// same direction this guard already fails in, and the alternative — a
    /// durable in-flight journal replayed at startup — is a new on-disk
    /// structure with its own crash semantics.
    async fn arm(cache: &Arc<AvailabilityCache>, partition: &str, address: &Url) -> Self {
        Self::arm_with_restore(cache, partition, address, false).await
    }

    async fn arm_with_restore(
        cache: &Arc<AvailabilityCache>,
        partition: &str,
        address: &Url,
        may_restore: bool,
    ) -> Self {
        let mut cleared = AvailabilityClear::new(cache, partition, address);
        // Read before clearing. The clear below destroys the only record of
        // which validator the cached body was filled under, and the reclaim
        // needs it.
        let (observed, superseded) = match read_avail(cache, partition, address).await {
            Ok((raw, etag)) => (
                raw,
                etag.map(|etag| {
                    let key = content_cache_key(partition, address, &etag);
                    (etag, key)
                }),
            ),
            Err(_) => (None, None),
        };
        // Every exit that neither publishes nor explicitly clears drops this
        // guard, and its clear removes the only pointer to the superseded body.
        // Hand the clear that body so it reclaims rather than strands it. The
        // two explicit exits both take the field back: `disarm` reclaims
        // conditionally (an identical rewrite republishes the same validator),
        // and `disarm_unchanged` keeps the body because nothing superseded it.
        cleared.superseded_content_key = superseded.as_ref().map(|(_, key)| key.clone());
        // Replace the observed validator atomically. A sweep between the read
        // and this swap must also prevent restoration after the backend call.
        let mut restore_marker = None;
        if may_restore && superseded.is_some() {
            let marker = encode_avail("");
            if matches!(
                compare_and_put_off_runtime(cache, &cleared.key, observed, marker.clone()).await,
                Ok(true)
            ) {
                restore_marker = Some(marker);
            }
        }
        // A failure here does NOT abort the mutation, and that is deliberate.
        //
        // If it did, an unwritable cache index would refuse the caller's
        // writes: a cache would be blocking the data path over its own
        // bookkeeping, which is the wrong trade in every direction. Nor does it
        // fail the mutation afterwards — by then the backend has committed, and
        // reporting failure would have callers retry a write that already
        // landed.
        //
        // What it costs is real and worth naming: the old row survives, the
        // backend moves, and the later clear and this guard's `Drop` are likely
        // to fail for the same reason — so the row can go on answering the
        // fallback with a superseded validator. That needs no crash. It does
        // need `lost_backing_fallback` enabled AND a later backing-store outage
        // AND a cache index that cannot be written, all at once, each of which
        // is already a degraded state. Hence `warn`: this is the signal an
        // operator needs, not a `debug` line.
        if restore_marker.is_none()
            && let Err(error) = remove_index_off_runtime(cache, &cleared.key).await
        {
            tracing::warn!(
                address = cleared.address,
                error = %error,
                "byte cache could not clear an availability row ahead of a mutation; \
                 the availability fallback for this address may now name a superseded \
                 validator"
            );
        }
        Self {
            clear: cleared,
            superseded,
            restore_marker,
        }
    }

    /// The mutation completed. Reclaim the body of the validator it superseded,
    /// unless that is the validator now published — a rewrite of identical
    /// content republishes the same etag, and reclaiming it would evict the
    /// body this operation just stored.
    ///
    /// # Why this reclaim stays inline
    ///
    /// Every caller is an `async fn`, so this is a runtime worker parked on
    /// SQLite for as long as the removal takes — the cost profile
    /// [`remove_index_off_runtime`] exists to move, and this is one of the
    /// content reclaims its test rules out. Both orderings of an awaited
    /// version lose something a bounded stall does not. Reclaiming first: this
    /// method consumes the guard, so an await inside it is a point at which the
    /// caller's future can be dropped with the guard still armed, and the
    /// `Drop` below would clear the availability row the mutation just
    /// published. Disarming first: a cancelled reclaim strands the superseded
    /// body, which is keyed by a validator no read looks up and which an
    /// unbudgeted cache never evicts, so nothing else can ever reclaim it.
    fn disarm(self, now_published: Option<&str>) {
        if let Some((etag, content_key)) = &self.superseded
            && Some(etag.as_str()) != now_published
        {
            let _ = self.clear.cache.remove_index(content_key);
        }
        let mut guard = self;
        guard.clear.armed = false;
        // The reclaim above is the authoritative one, and it is conditional;
        // the clear's copy is the unconditional fallback for exits that never
        // get here. Take it back so a later drop cannot evict the body this
        // operation just republished.
        guard.clear.superseded_content_key = None;
    }

    /// The operation returned without changing anything at the backend, so the
    /// pre-write state is still current: **restore the row the write-ahead
    /// clear removed**, and keep the body it names.
    ///
    /// Restoring is what makes this exit whole rather than merely quiet. The
    /// row is the address's only last-known-validator fallback AND the only
    /// pointer to the cached body, so leaving it absent both discards a
    /// fallback that is still accurate and strands that body — the next guard
    /// reads an absent row, captures no superseded validator, and reclaims
    /// nothing.
    ///
    /// A concurrent sweep removes the marker, and a newer publication replaces
    /// it. Either change makes the restore refuse, even if the row is now absent.
    async fn disarm_unchanged(mut self) {
        self.clear.armed = false;
        // The body stays, so the clear's unconditional reclaim must not fire
        // even if this frame unwinds below.
        self.clear.superseded_content_key = None;
        let (Some(marker), Some((etag, _))) = (self.restore_marker.take(), self.superseded.take())
        else {
            return;
        };
        let key = self.clear.key.clone();
        match compare_and_put_off_runtime(
            &self.clear.cache,
            &key,
            Some(marker),
            encode_avail(&etag),
        )
        .await
        {
            Ok(true) => {}
            // A refusal leaves the concurrent sweep or publication intact.
            // An unrestored marker has no validator to serve during an outage.
            Ok(false) => tracing::debug!(
                address = self.clear.address,
                "byte cache did not restore an availability row after a mid-flight \
                 redirect: the row moved during the step"
            ),
            Err(error) => tracing::debug!(
                address = self.clear.address,
                error = %error,
                "byte cache could not restore an availability row after a mid-flight redirect"
            ),
        }
    }
}

/// Sweeps a mutation's child prefix unless all explicit invalidations succeed.
///
/// An inner error propagated with `?`, or a dropped mutation future, skips the
/// explicit sweeps after the backend call. [`MutationGuard`] clears only the
/// address's own row; it cannot invalidate child rows or their in-flight tees.
/// This guard sweeps the subtree on those abandoned paths and disarms
/// only after all explicit row and subtree clears succeed. Any invalidation
/// error leaves it armed, even if its own subtree sweep succeeds.
///
/// Arming does no I/O: a write-ahead prefix sweep would discard child fallback
/// entries while the backend operation is still in progress. Keeping the sweep
/// at completion preserves that availability window on the success path.
///
/// The guard records no persistent in-flight prefix. If the process exits
/// after the backend commits but before the subtree sweep completes, child
/// rows can survive a cache reopen and remain eligible for the availability
/// fallback. Cleanup on drop covers errors and cancellation within a running
/// process; it does not provide crash recovery.
struct SubtreeClear {
    // Drop takes the target under the same lock held by the blocking sweep.
    // A queued sweep therefore cannot clear a newer fill after cancellation.
    target: Arc<Mutex<Option<MutationSubtree>>>,
    armed: bool,
}

struct MutationSubtree {
    cache: Arc<Cache>,
    partition: String,
    generations: Arc<Mutex<GenerationMap>>,
    prefix: Url,
}

impl MutationSubtree {
    fn clear(&self, sweep: SubtreeSweep<'_>) -> Result<()> {
        sweep.clear(
            &self.cache,
            &self.partition,
            &self.generations,
            &self.prefix,
        )
    }
}

impl SubtreeClear {
    fn arm(
        cache: &Arc<Cache>,
        partition: &str,
        generations: &Arc<Mutex<GenerationMap>>,
        prefix: &Url,
    ) -> Self {
        Self {
            target: Arc::new(Mutex::new(Some(MutationSubtree {
                cache: Arc::clone(cache),
                partition: partition.to_string(),
                generations: Arc::clone(generations),
                prefix: prefix.clone(),
            }))),
            armed: true,
        }
    }

    async fn sweep(&self, sweep: SubtreeSweep<'static>) -> Result<()> {
        let target = Arc::clone(&self.target);
        tokio::task::spawn_blocking(move || {
            let target = target.lock().unwrap_or_else(|e| e.into_inner());
            match target.as_ref() {
                Some(target) => target.clear(sweep),
                None => Ok(()),
            }
        })
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("byte cache subtree sweep failed: {error}"),
            )
        })?
    }

    fn disarm(mut self) {
        self.armed = false;
    }
}

impl Drop for SubtreeClear {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        // A dropped future has no async completion path. Finish the sweep before
        // returning so a subsequent fill cannot race a detached cleanup.
        let target = self.target.lock().unwrap_or_else(|e| e.into_inner()).take();
        if let Some(target) = target
            && let Err(error) = target.clear(SubtreeSweep::Invalidate)
        {
            tracing::debug!(
                prefix = %origin_only(&target.prefix),
                code = ?error.code(),
                "byte cache could not clear a subtree during mutation guard cleanup"
            );
        }
    }
}

/// Stage and swap an availability row on the blocking pool, including any
/// wait to replace a CAS file held by another process.
async fn compare_and_put_off_runtime(
    cache: &Arc<AvailabilityCache>,
    key: &str,
    expected: Option<Vec<u8>>,
    new: Vec<u8>,
) -> Result<bool> {
    let cache = Arc::clone(cache);
    let key = key.to_string();
    blocking::run(move |pool| cache.put_availability(pool, &key, expected.as_deref(), &new))
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("cache compare-and-put task panicked: {error}"),
            )
        })?
}

/// `Cache::remove_index` on the blocking pool.
///
/// It takes the connection mutex, runs a handful of SQLite statements and may
/// unlink a blob, all synchronously, so calling it straight from an async fn
/// parks a runtime worker for as long as the index write takes — bounded by the
/// `busy_timeout` ceiling under cross-process contention on one state root.
///
/// # The test a removal must pass before it hops
///
/// Calling this instead of `remove_index` is not a free swap: it introduces an
/// await, and an await does two things at once. It is a point at which the
/// caller's whole future can be dropped, so nothing after it in the operation
/// is guaranteed to run. And dropping it detaches the `spawn_blocking` task,
/// which removes `key` anyway, unconditionally, whenever a blocking thread next
/// frees up — possibly after some other operation has published that same key.
///
/// So a site may hop only if **a cancelled removal lands in the same state a
/// completed one does**, which needs both halves:
///
/// - **Skipping it costs nothing.** An armed [`AvailabilityClear`] is live
///   across the await and its `Drop` performs the same removal, so a cancelled
///   caller repeats the work rather than abandoning it.
/// - **Doing it late costs nothing.** Removing an availability row costs one
///   fallback entry and never strands bytes: the body a row names is still
///   reachable on the strict path while the backend reports that validator,
///   which is exactly the case for the newer row a late removal could hit.
///
/// The four reclaims of **content** rows fail both halves, and that is why each
/// of them calls `remove_index` inline. A content reclaim runs after the only
/// row naming that body has been cleared, tombstoned or superseded, so no guard
/// holds the same key as a backstop, no read looks up a validator the backend
/// does not report, and a cache with no size budget never evicts: skipping it
/// strands the body permanently, and doing it late can delete a body some other
/// operation has since republished under the same validator. The four are
/// [`MutationGuard::disarm`], [`record_latest_guarded_impl`]'s prune of the
/// validator a fill supersedes, [`clear_latest_impl`]'s prune of the validator
/// a clear tombstones, and [`finalize_committed_tee_impl`]'s discard of a tee
/// body a concurrent mutation invalidated.
///
/// [`record_latest_guarded_impl`]'s prune travels in the same blocking task as
/// its publish and owns the caller's [`ReadGuard`] there. That keeps
/// cancellation from inserting an async drop between the landed swap, the
/// content reclaim and the disarm.
///
/// Two further places keep an inline `remove_index` for reasons of their own:
///
/// - [`AvailabilityClear::drop`] must survive unwind, and a detached task's
///   failure there is unobservable.
/// - [`clear_watched_object`] removes the row within the change-event hook so
///   the caller can log a failure before delivering the event. A push watch
///   already runs the hook on the blocking pool.
async fn remove_index_off_runtime(cache: &Arc<Cache>, key: &str) -> Result<()> {
    let cache = Arc::clone(cache);
    let key = key.to_string();
    tokio::task::spawn_blocking(move || cache.remove_index(&key))
        .await
        .map_err(|error| {
            Error::new(
                ErrorCode::Internal,
                format!("cache index-removal task panicked: {error}"),
            )
        })?
}

/// Remove an availability row and reclaim the content row named by the exact
/// bytes that were deleted.
///
/// [`Cache::remove_index_returning`] holds an IMMEDIATE transaction across the
/// read and delete, so the parsed validator cannot be from an earlier row that
/// a concurrent writer has since replaced. The content reclaim is synchronous
/// in the same blocking task: cancellation may detach the task, but cannot
/// separate the row removal from the cleanup it determines.
fn retry_transient_once<T>(mut operation: impl FnMut() -> Result<T>) -> Result<T> {
    let first = operation();
    if matches!(&first, Err(error) if error.code() == ErrorCode::Transient) {
        operation()
    } else {
        first
    }
}

fn remove_availability_and_reclaim(
    cache: &Cache,
    key: &str,
    partition: &str,
    address: &Url,
) -> Result<()> {
    let removed = match retry_transient_once(|| cache.remove_index_returning(key)) {
        Ok(removed) => removed,
        Err(error) => {
            // Invalidating the row outranks reporting its bytes. A transient
            // database error received one fresh attempt above; if exact
            // inspection still fails, retain the fail-safe behavior and
            // remove the index entry without guessing which body it named.
            cache.remove_index(key)?;
            tracing::debug!(
                address = %trace_address(address),
                error = %error,
                "byte cache removed an availability row it could not inspect without \
                 reclaiming the body it named"
            );
            return Ok(());
        }
    };
    if let Some(previous) = removed
        .as_ref()
        .and_then(|object| parse_avail(&object.bytes))
        && let Err(error) = cache.remove_index(&content_cache_key(partition, address, &previous))
    {
        tracing::debug!(
            address = %trace_address(address),
            error = %error,
            "byte cache could not reclaim the body named by a removed availability row"
        );
    }
    Ok(())
}

async fn remove_availability_and_reclaim_off_runtime(
    cache: &Arc<Cache>,
    key: &str,
    partition: &str,
    address: &Url,
) -> Result<()> {
    let cache = Arc::clone(cache);
    let key = key.to_string();
    let partition = partition.to_string();
    let address = address.clone();
    tokio::task::spawn_blocking(move || {
        remove_availability_and_reclaim(&cache, &key, &partition, &address)
    })
    .await
    .map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("cache availability-removal task panicked: {error}"),
        )
    })?
}

#[derive(Clone, Copy)]
enum OnTombstoneError {
    RemoveCurrent,
    RemoveObserved,
}

/// Compare-and-tombstone on the blocking pool, with the body reclaim owned by
/// the same detached task.
async fn clear_compare_off_runtime(
    cache: &Arc<AvailabilityCache>,
    expected: Option<Vec<u8>>,
    on_error: OnTombstoneError,
    bump_on_clear: Option<Arc<Mutex<GenerationMap>>>,
    partition: &str,
    address: &Url,
    previous_content_key: Option<String>,
) -> Result<bool> {
    let cache = Arc::clone(cache);
    let key = availability_index_key(partition, address);
    let partition = partition.to_string();
    let address = address.clone();
    // Hold this address's gate through comparison, generation bump and reclaim.
    // Move it into the blocking task: dropping the caller after publication
    // must not let a new tee snapshot the generation before it advances.
    let registration_gate = if let Some(map) = &bump_on_clear {
        let (slot, gate) = TeeRegistration::reserve(map.clone(), &address);
        Some((gate.lock_owned().await, slot))
    } else {
        None
    };
    blocking::run(move |pool| {
        let mut reclaim = ContentReclaim::arm(&cache, &address, previous_content_key);
        let expected = expected.as_deref();
        let mut swapped = cache.put_availability(pool, &key, expected, &encode_avail(""));
        if swapped.is_err() && matches!(on_error, OnTombstoneError::RemoveObserved) {
            // Staging a tombstone can fail even when an exact deletion can
            // succeed. A later publisher retains its row in both attempts.
            swapped = cache.remove_availability_if_current(&key, expected);
        }
        match swapped {
            Ok(true) => {
                if let Some((_, slot)) = &registration_gate {
                    bump_generation_key(&slot.generations, &slot.address);
                }
                reclaim.reclaim();
                drop(registration_gate);
                Ok(true)
            }
            Ok(false) => {
                reclaim.stand_down();
                Ok(false)
            }
            Err(error) if matches!(on_error, OnTombstoneError::RemoveObserved) => {
                reclaim.stand_down();
                Err(error)
            }
            Err(compare_error) => {
                // The failure is ambiguous: the tombstone may have committed.
                // Remove the row that exists now and reclaim the body it
                // actually named. Reclaim the pre-swap validator as well; if
                // the tombstone did land, the removed row names no body.
                tracing::debug!(
                    address = %trace_address(&address),
                    error = %compare_error,
                    "byte cache compare-and-tombstone failed; settling invalidation by removal"
                );
                if let Some((_, slot)) = &registration_gate {
                    bump_generation_key(&slot.generations, &slot.address);
                }
                let cleanup = remove_availability_and_reclaim(&cache, &key, &partition, &address);
                reclaim.reclaim();
                drop(registration_gate);
                cleanup?;
                Ok(true)
            }
        }
    })
    .await
    .map_err(|error| {
        Error::new(
            ErrorCode::Internal,
            format!("cache compare-and-clear task panicked: {error}"),
        )
    })?
}

/// The object info a read result reports, whichever shape it took. A redirect
/// carries none — the follower below this layer resolves it into one of the
/// other shapes before the cache sees a validator.
fn result_info(result: &ReadResult) -> Option<&ObjectInfo> {
    match result {
        ReadResult::Bytes { info, .. } => Some(info),
        ReadResult::Stream { info, .. } => Some(info),
        ReadResult::LocalDelegate(local) => Some(&local.info),
        ReadResult::Redirect(_) => None,
    }
}

/// Why [`ProvenValidator::whole`] refused a cacheable result, so the cache
/// did not store it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FillSkip {
    Redirect,
    NoEtag,
    EmptyEtag,
    UnspecifiedEtag,
}

impl FillSkip {
    /// The reason exactly when `whole` refuses `info`, so the report cannot
    /// drift from the fill decision. A redirect carries no info. `whole`
    /// accepts every nonempty `Strong` or `Weak` etag, so no `Weak` reason
    /// exists. An empty or undeclared token cannot identify cached bytes.
    /// Only a missing token permits the size and mtime fallback.
    fn of(info: Option<&ObjectInfo>) -> Option<Self> {
        let Some(info) = info else {
            return Some(Self::Redirect);
        };
        if ProvenValidator::whole(info).is_some() {
            return None;
        }
        Some(match info.etag.as_deref() {
            None => Self::NoEtag,
            Some("") => Self::EmptyEtag,
            Some(_) => Self::UnspecifiedEtag,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::Redirect => "redirect",
            Self::NoEtag => "no_etag",
            Self::EmptyEtag => "empty_etag",
            Self::UnspecifiedEtag => "unspecified_etag",
        }
    }
}

/// Whether a publish attempt left the availability row in a state its caller
/// may stop guarding.
///
/// A [`ReadGuard`] may only disarm on [`Settled`](Self::Settled). The
/// distinction is not "did the publish succeed": both a published validator
/// and a removed row are safe, because an absent row names nothing. What is
/// unsafe is the row still naming a validator the fill superseded, which is
/// what happens when the publish could neither be attempted nor undone.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[must_use]
enum PublishOutcome {
    /// Publication or cleanup is complete, including when a competing row
    /// proves current or is replaced by a later writer.
    Settled,
    /// The row may still name a validator this fill superseded. The caller
    /// must keep its guard armed so `Drop` tries the removal again.
    Unsettled,
}

/// A validator the backend has already returned from a completed read.
///
/// This exists so [`ReadGuard`] cannot be armed too early. Before `inner.read`
/// returns there is no [`ObjectInfo`], so there is no `ProvenValidator`, so
/// there is no `ReadGuard` — the discipline is a type error rather than a
/// comment someone has to remember.
#[derive(Clone)]
struct ProvenValidator {
    key: String,
    implicit_size: Option<u64>,
    /// What a fill under this validator records with its row, from which
    /// [`hit_info`] derives `key` again.
    stored: EntryValidator,
}

impl ProvenValidator {
    /// A declared-strong, nonempty etag, required for ranges and pins.
    /// Whole-object requests without a pin may also use [`Self::whole`].
    fn proved(info: &ObjectInfo) -> Option<Self> {
        (info.etag_strength == EtagStrength::Strong)
            .then(|| info.etag.clone())
            .flatten()
            .filter(|etag| !etag.is_empty())
            .map(|etag| Self {
                key: Self::strong_key(&etag),
                implicit_size: None,
                stored: EntryValidator {
                    etag: Some(EntryEtag::Strong(etag)),
                    mtime_ns: info.mtime.and_then(mtime_ns),
                },
            })
    }

    fn key_is_strong(key: &str) -> bool {
        !key.starts_with("\0W") && !key.starts_with("\0M")
    }

    // Preserve existing strong keys, escaping only the reserved internal prefix.
    fn strong_key(etag: &str) -> String {
        if etag.starts_with('\0') {
            format!("\0S{etag}")
        } else {
            etag.to_owned()
        }
    }

    /// Whole representations can use weak validators. Distinct prefixes keep
    /// weak etags and implicit size/mtime identities disjoint from strong etags.
    fn whole(info: &ObjectInfo) -> Option<Self> {
        match (info.etag.as_deref(), info.etag_strength) {
            (Some(etag), EtagStrength::Strong) if !etag.is_empty() => Self::proved(info),
            (Some(etag), EtagStrength::Weak) if !etag.is_empty() => Some(Self {
                key: format!("\0W{etag}"),
                implicit_size: None,
                stored: EntryValidator {
                    etag: Some(EntryEtag::Weak(etag.to_owned())),
                    mtime_ns: info.mtime.and_then(mtime_ns),
                },
            }),
            // The key does not depend on whether the mtime is recordable,
            // so an observation still names the revision it saw; only a fill
            // needs the record ([`Self::whole_for_fill`]).
            (None, _) => {
                let size = info.size?;
                let mtime = info.mtime?;
                let (seconds, _) = Self::floored_mtime(mtime);
                Some(Self {
                    key: format!("\0M{size}:{seconds}"),
                    implicit_size: Some(size),
                    stored: EntryValidator {
                        etag: None,
                        mtime_ns: mtime_ns(mtime),
                    },
                })
            }
            _ => None,
        }
    }

    /// Validator admission for filling the byte cache.
    ///
    /// Implicit `size + mtime` keys require an age guard so a fill during the
    /// object's modification second cannot stay cached across a later same-size
    /// rewrite in that second:
    /// - When HTTP response metadata carries `Date`, apply RFC 9110 §8.8.2.2
    ///   (`Date - Last-Modified >= 60 s`; fail closed on unparsable `Date`).
    /// - Otherwise require `read_started_at - floored_mtime >= 2 s`.
    ///
    /// A weak or implicit result whose mtime an `i64` of nanoseconds cannot
    /// hold is not filled: a hit under those keys reports only the mtime its
    /// row records, and an implicit row could not record the mtime that
    /// derives its key. A strong hit takes the mtime of a stat that derives
    /// its key, so a strong fill records what it can.
    fn whole_for_fill(info: &ObjectInfo, read_started_at: std::time::SystemTime) -> Option<Self> {
        const HTTP_IMPLICIT_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(60);
        const LOCAL_IMPLICIT_MIN_AGE: std::time::Duration = std::time::Duration::from_secs(2);

        let proof = Self::whole(info)?;
        if Self::key_is_strong(&proof.key) {
            return Some(proof);
        }
        if info.mtime.is_some() && proof.stored.mtime_ns.is_none() {
            return None;
        }
        if proof.implicit_size.is_none() {
            return Some(proof);
        }
        let (_, floored) = Self::floored_mtime(info.mtime?);
        let aged = match info.system_metadata.as_ref().and_then(|meta| {
            meta.iter()
                .find(|(name, _)| name.eq_ignore_ascii_case("date"))
                .map(|(_, value)| value.as_str())
        }) {
            Some(date) => httpdate::parse_http_date(date)
                .ok()
                .and_then(|response_date| response_date.duration_since(floored).ok())
                .is_some_and(|age| age >= HTTP_IMPLICIT_MIN_AGE),
            None => read_started_at
                .duration_since(floored)
                .is_ok_and(|age| age >= LOCAL_IMPLICIT_MIN_AGE),
        };
        aged.then_some(proof)
    }

    /// Floor `mtime` to whole Unix seconds, including timestamps before the epoch.
    fn floored_mtime(mtime: std::time::SystemTime) -> (i128, std::time::SystemTime) {
        match mtime.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => {
                let secs = d.as_secs();
                (
                    i128::from(secs),
                    std::time::UNIX_EPOCH + std::time::Duration::from_secs(secs),
                )
            }
            Err(e) => {
                let secs = e.duration().as_secs() + u64::from(e.duration().subsec_nanos() != 0);
                (
                    -i128::from(secs),
                    std::time::UNIX_EPOCH - std::time::Duration::from_secs(secs),
                )
            }
        }
    }

    fn etag(&self) -> &str {
        &self.key
    }
}

/// Invalidates `address` unless the fill reaches its publish. **Armed only
/// AFTER the backend read has returned successfully**, which
/// [`ProvenValidator`] enforces.
///
/// The arming point is not a style choice. A read never mutates, so a failed
/// read must not invalidate — and arming across `inner.read` would mean one
/// failed read destroys the very fallback that read exists to fall back on,
/// which is the feature inverting itself. Once the read has returned a
/// validator, though, that validator is proof the row's current contents are
/// superseded, and every exit before the publish must clear.
struct ReadGuard {
    clear: AvailabilityClear,
    // Dropped after the clear, including when an availability task detaches.
    _range_fill: Option<Arc<RangeFillTicket>>,
}

impl ReadGuard {
    /// `snapshot` is the availability row as it stood at the read's start —
    /// the same bytes the publish is fenced on. The validator it names is the
    /// one this read has proved superseded, so the body under it is
    /// unreachable the moment this guard's clear fires: the strict path keys on
    /// validators a backend still reports, and an unbudgeted cache never
    /// evicts. Reclaiming it here is the counterpart of the prune
    /// [`record_latest_guarded_impl`] does on the path that publishes instead.
    fn arm(
        cache: &Arc<AvailabilityCache>,
        partition: &str,
        address: &Url,
        proof: &ProvenValidator,
        snapshot: Option<&[u8]>,
    ) -> Self {
        let mut clear = AvailabilityClear::new(cache, partition, address);
        clear.superseded_content_key = snapshot
            .and_then(parse_avail)
            // A read that re-proves the validator the row already names has
            // superseded nothing; reclaiming there would evict the body this
            // very read is about to serve from.
            .filter(|previous| previous != proof.etag())
            .map(|previous| content_cache_key(partition, address, &previous));
        Self {
            clear,
            _range_fill: None,
        }
    }
}

/// A read failure propagates. The read-modify-write loops below exit only when
/// this read and the swap agree on the row's current value, so collapsing an
/// unreadable row to "absent" would make their exit condition unreachable
/// whenever the row is present but its blob cannot be read.
async fn read_avail(
    cache: &Arc<Cache>,
    partition: &str,
    address: &Url,
) -> Result<(Option<Vec<u8>>, Option<String>)> {
    let raw = cache
        .get_verified_entry_async(&availability_index_key(partition, address))
        .await?
        .map(|object| object.bytes);
    let etag = raw.as_deref().and_then(parse_avail);
    Ok((raw, etag))
}

/// Snapshot the address's availability row at the START of a cacheable read, so
/// a later fill can prove no mutation landed during the read. Threaded to
/// [`ByteCacheWrapper::record_latest`], which publishes only against these exact
/// bytes.
///
/// An absent row is **seeded** with a tombstone first. An absent row is the one
/// state that carries no information: a snapshot of "absent" cannot tell a
/// never-mutated address from one whose tombstone was evicted mid-read, which
/// is precisely how a superseded validator gets republished. Seeding costs one
/// small write, on the cold path only (a row that exists is snapshotted as-is),
/// where it is dwarfed by the backend round-trip the read is about to make.
///
/// `None` means the row could neither be read nor seeded — a read-only cache,
/// or an I/O fault. The fill then has nothing to prove itself against and
/// [`record_latest_guarded_impl`] skips the availability index. Whether the
/// read's content fill lands is a separate question the cache answers for
/// itself: a read-only cache refuses that too, an I/O fault may or may not.
async fn snapshot_avail(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    address: &Url,
) -> Option<Vec<u8>> {
    let key = availability_index_key(partition, address);
    for _ in 0..AVAIL_CAS_ATTEMPTS {
        let (raw, _) = read_avail(cache, partition, address).await.ok()?;
        if raw.is_some() {
            return raw;
        }
        // The swap stages and publishes synchronously, even for a tiny seed.
        let seed = encode_avail("");
        let seed_cache = Arc::clone(cache);
        let seed_key = key.clone();
        let seed_bytes = seed.clone();
        let seeded = blocking::run(move |pool| {
            seed_cache.put_availability(pool, &seed_key, None, &seed_bytes)
        })
        .await
        .ok()?
        .ok()?;
        if seeded {
            return Some(seed);
        }
    }
    None
}

/// A registered address's mutation-generation slot. Present in the
/// [`GenerationMap`] while a tee or an observed-row clear holds it.
#[derive(Default)]
struct GenerationEntry {
    /// Serialize conditional clears with new tee generation snapshots for
    /// this address, without holding the registry mutex during cache I/O.
    registration_gate: Arc<tokio::sync::Mutex<()>>,
    /// Number of live [`TeeRegistration`]s for the address; the entry is
    /// removed when this reaches zero.
    refcount: usize,
    /// Bump counter — advanced by a mutation while the entry is registered,
    /// compared against a tee's start snapshot at commit.
    generation: u64,
}

/// Address string → mutation-generation slot for addresses with an in-flight
/// tee or conditional clear. Bounded by concurrency, not mutation cardinality.
type GenerationMap = HashMap<String, GenerationEntry>;

/// RAII registration of an in-flight stream tee against an address's mutation
/// generation. While at least one registration is live for an address the map
/// holds its [`GenerationEntry`], so a mutation through this stack can bump the
/// generation and invalidate the tee's late commit; dropping the last
/// registration removes the entry.
struct TeeRegistration {
    generations: Arc<Mutex<GenerationMap>>,
    address: String,
}

impl TeeRegistration {
    fn reserve(
        generations: Arc<Mutex<GenerationMap>>,
        address: &Url,
    ) -> (Self, Arc<tokio::sync::Mutex<()>>) {
        let address = address.as_str().to_owned();
        let gate = {
            let mut map = generations
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            let entry = map.entry(address.clone()).or_default();
            entry.refcount += 1;
            entry.registration_gate.clone()
        };
        (
            Self {
                generations,
                address,
            },
            gate,
        )
    }

    async fn register(generations: Arc<Mutex<GenerationMap>>, address: &Url) -> (Self, u64) {
        let (slot, gate) = Self::reserve(generations, address);
        let _guard = gate.lock().await;
        let start = slot.current();
        (slot, start)
    }

    /// The address's current mutation generation, for the commit-time check.
    fn current(&self) -> u64 {
        self.generations
            .lock()
            .ok()
            .and_then(|map| map.get(&self.address).map(|entry| entry.generation))
            .unwrap_or(0)
    }
}

impl Drop for TeeRegistration {
    fn drop(&mut self) {
        if let Ok(mut map) = self.generations.lock()
            && let Some(entry) = map.get_mut(&self.address)
        {
            entry.refcount = entry.refcount.saturating_sub(1);
            if entry.refcount == 0 {
                map.remove(&self.address);
            }
        }
    }
}

/// Advance a single registered address's mutation generation; a no-op when no
/// tee is registered for it (so an untracked mutation neither bumps nor leaks).
fn bump_generation_key(generations: &Mutex<GenerationMap>, address: &str) {
    if let Ok(mut map) = generations.lock()
        && let Some(entry) = map.get_mut(address)
    {
        entry.generation += 1;
    }
}

/// Invalidate a single watched object: **fence in-flight reads first, then
/// drop the row.**
///
/// The ordering is the point, and it is the same one `clear_subtree_impl`
/// needs. The bump is in-memory and instant; the removal is a SQLite statement
/// that can wait out the busy timeout and unlink a blob. Removing first leaves
/// a window in which a read tee draining this address commits, finds its
/// generation unchanged AND the row unchanged, and republishes the validator
/// this event is invalidating — so a deleted object answers the fallback as
/// current. Bumping first closes the tee's check from the first instant,
/// whatever the removal then costs or whether it succeeds at all.
///
/// [`GapSweepStream`] runs the entire hook inline for a pull watch. A push
/// watch awaits the hook on the blocking pool so the fence and removal both
/// finish before the consumer observes the event.
fn clear_watched_object(
    cache: &Cache,
    partition: &str,
    generations: &Mutex<GenerationMap>,
    address: &Url,
) -> Result<()> {
    bump_generation_key(generations, address.as_str());
    remove_availability_and_reclaim(
        cache,
        &availability_index_key(partition, address),
        partition,
        address,
    )
}

/// Owns the open backend stream while a caller's sweep is pending. Its
/// destructor may join a backend thread. Keep the runtime handle so a caller
/// can also drop the pending future from outside the runtime.
struct PendingWatchStream {
    stream: Option<ChangeStream>,
    runtime: tokio::runtime::Handle,
}

impl Drop for PendingWatchStream {
    fn drop(&mut self) {
        if let Some(stream) = self.stream.take() {
            self.runtime.spawn_blocking(move || drop(stream));
        }
    }
}

/// Paths match the literal spelling used by byte-cache keys, including on
/// case-insensitive roots. Caller opens retain validated bodies. A nonterminal redirect batch can
/// invalidate children while the destination itself still names the old body.
#[derive(Clone, Copy)]
enum SubtreeSweep<'a> {
    WatchOpen(&'a CancellationToken),
    Invalidate,
    RedirectChildren,
}

#[derive(Clone, Copy)]
enum SubtreeRows {
    Availability,
    Content,
}

impl SubtreeSweep<'_> {
    fn check_cancel(self) -> Result<()> {
        if let Self::WatchOpen(cancel) = self
            && cancel.is_cancelled()
        {
            return Err(Error::new(
                ErrorCode::Cancelled,
                "byte cache watch open cancelled",
            ));
        }
        Ok(())
    }

    fn covers(self, prefix: &Url, address: &Url) -> bool {
        address::is_ancestor_or_self(prefix, address)
            && (!matches!(self, Self::RedirectChildren)
                || ovstorage_layer::node_path(prefix) != ovstorage_layer::node_path(address))
    }

    fn fence(self, generations: &Mutex<GenerationMap>, prefix: &Url) -> Result<()> {
        let mut map = generations
            .lock()
            .map_err(|_| Error::new(ErrorCode::Internal, "byte cache generation lock poisoned"))?;
        for (address, entry) in map.iter_mut() {
            if Url::parse(address).is_ok_and(|address| self.covers(prefix, &address)) {
                entry.generation += 1;
            }
        }
        Ok(())
    }

    fn clear(
        self,
        cache: &Cache,
        partition: &str,
        generations: &Mutex<GenerationMap>,
        prefix: &Url,
    ) -> Result<()> {
        self.check_cancel()?;
        // Fence in-flight tees before either namespace changes. A failure in
        // one namespace still allows the other to be cleared.
        let namespaces: &[SubtreeRows] = match self {
            Self::WatchOpen(_) => &[SubtreeRows::Availability],
            _ => &[SubtreeRows::Availability, SubtreeRows::Content],
        };
        let mut outcome = self.fence(generations, prefix);
        for &rows in namespaces {
            outcome = outcome.and(clear_subtree_rows(cache, partition, prefix, self, rows));
        }
        self.check_cancel()?;
        outcome
    }
}

fn clear_subtree_rows(
    cache: &Cache,
    partition: &str,
    prefix: &Url,
    sweep: SubtreeSweep<'_>,
    rows: SubtreeRows,
) -> Result<()> {
    let namespace = match rows {
        SubtreeRows::Availability => availability_prefix(partition),
        SubtreeRows::Content => content_prefix(partition),
    };
    let scheme = format!("{namespace}{}:", prefix.scheme());
    // Pinned prefixes must inspect the query after the path. Page only over
    // the selected path range, continuing past any individually unwritable row.
    let remove_range = |mut start: String, end: String| {
        const PAGE: u32 = 256;
        let mut outcome = Ok(());
        loop {
            sweep.check_cancel()?;
            let keys = retry_transient_once(|| cache.entry_keys_in_range(&start..&end, 0, PAGE))?;
            for key in &keys {
                sweep.check_cancel()?;
                // Content keys append a NUL and an opaque validator to the URL.
                let raw = &key[namespace.len()..];
                let url = raw.split_once('\0').map_or(raw, |(url, _)| url);
                if Url::parse(url).is_ok_and(|address| sweep.covers(prefix, &address)) {
                    outcome = outcome.and(retry_transient_once(|| cache.remove_index(key)));
                }
            }
            if keys.len() < PAGE as usize {
                return outcome;
            }
            start.clone_from(&keys[keys.len() - 1]);
            start.push('\0');
        }
    };
    let clear_origin = |origin: &str| -> Result<()> {
        let path = ovstorage_layer::node_path(prefix);
        let node = format!("{origin}{}", path.strip_suffix('/').unwrap_or(path));
        let mut outcome = Ok(());
        if !matches!(sweep, SubtreeSweep::RedirectChildren) {
            let exact = match prefix.query() {
                Some(pin) => format!("{node}?{pin}"),
                None => node.clone(),
            };
            outcome = retry_transient_once(|| match rows {
                SubtreeRows::Availability => cache.remove_index(&exact),
                SubtreeRows::Content => cache.remove_prefix(&format!("{exact}\0")),
            });
            outcome = outcome.and(retry_transient_once(|| {
                cache.remove_prefix(&format!("{exact}#"))
            }));
            if prefix.query().is_none() {
                outcome = outcome.and(retry_transient_once(|| {
                    cache.remove_prefix(&format!("{node}?"))
                }));
            }
        }
        sweep.check_cancel()?;
        let dir = format!("{node}/");
        let end = format!("{node}0"); // '0' immediately follows '/' in binary order.
        let descendants = if origin == scheme && path == "/" {
            // The single-slash root also prefixes every hosted URL. Exclude
            // the double-slash bucket; its empty authority is handled separately.
            let left = remove_range(dir.clone(), format!("{dir}/"));
            left.and(remove_range(format!("{dir}0"), end))
        } else if prefix.query().is_some() || matches!(sweep, SubtreeSweep::RedirectChildren) {
            remove_range(dir, end)
        } else {
            retry_transient_once(|| cache.remove_prefix(&dir))
        };
        outcome.and(descendants)
    };

    let authority_start = format!("{scheme}//");
    let mut outcome = Ok(());
    if prefix.host_str().is_none() {
        // A non-special scheme can spell the same hostless node as scheme:/p
        // and scheme:///p. Neither spelling needs authority discovery.
        if !prefix.cannot_be_a_base() {
            outcome = clear_origin(&authority_start);
        }
        sweep.check_cancel()?;
        outcome = outcome.and(clear_origin(&scheme));
    } else {
        // Both namespaces keep userinfo, which subtree containment ignores.
        // Seek once per authority/path bucket, jumping over its entire path
        // range without enumerating the objects at unrelated hosts.
        let end = format!("{scheme}/0");
        let mut start = authority_start.clone();
        let mut cleared = std::collections::HashSet::new();
        loop {
            sweep.check_cancel()?;
            let Some(key) =
                retry_transient_once(|| cache.entry_keys_in_range(&start..&end, 0, 1))?.pop()
            else {
                break;
            };
            let authority_tail = &key[authority_start.len()..];
            let split = authority_tail
                .find(['/', '?', '#', '\0'])
                .unwrap_or(authority_tail.len());
            let origin = &key[..authority_start.len() + split];
            if !cleared.contains(origin)
                && Url::parse(&origin[namespace.len()..]).is_ok_and(|address| {
                    address.host_str() == prefix.host_str() && address.port() == prefix.port()
                })
            {
                outcome = outcome.and(clear_origin(origin));
                cleared.insert(origin.to_owned());
            }
            start.clear();
            start.push_str(origin);
            // For a bare authority advance only past its key; longer hostnames
            // can sort before its first path, fragment or query.
            start.push(match authority_tail.as_bytes().get(split) {
                Some(b'\0') => '\u{1}', // Skip every validator for a bare authority.
                Some(b'/') => '0',
                Some(b'?') => '@',
                Some(b'#') => '$',
                _ => '\0',
            });
        }
    }
    outcome
}

/// Invalidate the node and its descendants, including bodies whose
/// availability row was already removed by a watch open.
fn clear_subtree_impl(
    cache: &Cache,
    partition: &str,
    generations: &Mutex<GenerationMap>,
    address: &Url,
) -> Result<()> {
    SubtreeSweep::Invalidate.clear(cache, partition, generations, address)
}

#[cfg(test)]
async fn record_latest_impl(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    address: &Url,
    snapshot: Option<Vec<u8>>,
    etag: &str,
) -> PublishOutcome {
    record_latest_guarded_impl(cache, partition, address, snapshot, etag, None).await
}

/// Publish against the exact observed row. Only a successful swap makes
/// the previous validator's body eligible for pruning.
fn publish_observed_fill(
    pool: &blocking::Pool,
    cache: &AvailabilityCache,
    partition: &str,
    address: &Url,
    observed: &[u8],
    etag: &str,
) -> Result<bool> {
    let key = availability_index_key(partition, address);
    let published = cache.put_availability(pool, &key, Some(observed), &encode_avail(etag))?;
    if published
        && let Some(previous) = parse_avail(observed)
        && previous != etag
    {
        let _ = cache.remove_index(&content_cache_key(partition, address, &previous));
    }
    Ok(published)
}

/// Record `etag` as the address's newest-fill validator, best-effort pruning
/// the superseded validator's content row. Shared by
/// [`ByteCacheWrapper::record_latest`] and the stream tee's commit. Both are
/// best-effort: the availability index answers only while the backend cannot,
/// so failing to record it must not fail a read that already holds valid
/// bytes. The publish is fenced on `snapshot`; see
/// [`ByteCacheWrapper::record_latest`].
///
/// The blocking task owns `guard` while the compare-and-put is in flight. A
/// caller cancelled after the guarded write commits therefore detaches a task
/// that still owns both halves of the transition: it prunes the superseded
/// body and disarms before releasing the guard. If cancellation wins before
/// the write, dropping the still-armed guard clears the old row instead.
async fn record_latest_guarded_impl(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    address: &Url,
    snapshot: Option<Vec<u8>>,
    etag: &str,
    guard: Option<ReadGuard>,
) -> PublishOutcome {
    // No snapshot: the row could neither be read nor seeded at read start, so
    // this fill has nothing to prove itself against and must not publish. That
    // leaves the row naming whatever it named before, which this read has just
    // superseded -- unsettled, so the caller's guard clears it. The content row
    // still lands and the strict validator-keyed path is unaffected.
    let Some(snapshot) = snapshot else {
        return PublishOutcome::Unsettled;
    };
    // Publish against the read-start fence once; a competing row is never overwritten.
    let task_cache = Arc::clone(cache);
    let task_partition = partition.to_owned();
    let task_address = address.clone();
    let task_etag = etag.to_owned();
    let task = blocking::run(move |pool| {
        let mut guard = guard;
        let swapped = publish_observed_fill(
            pool,
            &task_cache,
            &task_partition,
            &task_address,
            &snapshot,
            &task_etag,
        );
        if matches!(swapped, Ok(true))
            && let Some(guard) = guard.as_mut()
        {
            guard.clear.armed = false;
        }
        (swapped, guard)
    })
    .await;
    let (swapped, mut guard) = match task {
        Ok(result) => result,
        Err(error) => {
            // A panic unwinds the blocking closure and drops its still-armed
            // guard there, so the row has already taken the fail-safe path.
            tracing::debug!(
                address = %trace_address(address),
                error = %error,
                "byte cache availability publish task panicked"
            );
            return PublishOutcome::Unsettled;
        }
    };
    let key = availability_index_key(partition, address);
    let outcome = match swapped {
        Ok(true) => PublishOutcome::Settled,
        // The row moved since this read began. That is NOT proof a newer
        // state won it: a concurrent reader that started at the same point can
        // have published an OLDER validator, if it read before an out-of-band
        // change this read saw. This read holds a validator it proved current
        // and can see the row holds something else, so leaving it would be
        // knowingly answering the fallback with content this read superseded.
        //
        // Drop the row instead. Uniformly safe -- an absent row names no
        // validator -- and it costs at most a fallback entry, which the next
        // read re-seeds.
        Ok(false) => {
            // One re-read, and only to ask a narrower question than the swap
            // did: does the row already name the validator this read proved
            // current? Two concurrent misses on a hot address snapshot the same
            // bytes and prove the same validator, so the loser's swap refuses
            // on the winner's nonce alone -- and removing the row there empties
            // the fallback for a correct, current entry, under exactly the read
            // concurrency the fallback exists to serve.
            //
            // This is not a retry, and it must not become one: the row is left
            // as the winner wrote it, never rewritten. Only the answer changes,
            // from "remove" to "this is already what I would have published".
            // Any other value still means the world moved past this read, and
            // the removal below stands.
            if let Ok((_, current)) = read_avail(cache, partition, address).await
                && current.as_deref() == Some(etag)
            {
                PublishOutcome::Settled
            } else {
                tracing::debug!(
                    address = %trace_address(address),
                    "byte cache availability publish refused: the row moved during the read"
                );
                settled_by_removal(cache, address, &key).await
            }
        }
        // Best-effort by contract: the availability index is a fallback that
        // answers only while the backend cannot, so failing to record it must
        // not fail a read that already holds valid bytes. Erroring here would
        // make the same I/O fault fail or spare a read purely by whether the
        // read started before or after the fault.
        //
        // But this read proved `etag` current, so the row must not be left
        // naming an older validator whose bytes are still cached. Drop it: an
        // absent row costs the fallback, which beats answering with content
        // this read just superseded.
        Err(error) => {
            tracing::debug!(
                address = %trace_address(address),
                error = %error,
                "byte cache could not record the availability validator; invalidating"
            );
            settled_by_removal(cache, address, &key).await
        }
    };
    if outcome == PublishOutcome::Settled
        && let Some(guard) = guard.as_mut()
    {
        guard.clear.armed = false;
    }
    outcome
}

/// Remove the row, reporting whether that actually settled it. A removal that
/// fails leaves the row naming whatever it named, so the caller's guard has to
/// stay armed rather than trusting this frame to have handled it.
async fn settled_by_removal(cache: &Arc<Cache>, address: &Url, key: &str) -> PublishOutcome {
    match remove_index_off_runtime(cache, key).await {
        Ok(()) => PublishOutcome::Settled,
        Err(error) => {
            tracing::debug!(
                address = %trace_address(address),
                error = %error,
                "byte cache could not clear an availability row it could not publish"
            );
            PublishOutcome::Unsettled
        }
    }
}

/// Publish `etag` as the address's validator **as the mutation itself**, fenced
/// on `snapshot` — the availability row as it stood BEFORE the backend write
/// this publishes for.
///
/// The fence has to be the pre-write row, and the swap has to be a single
/// attempt. A write-through learns its validator only after `inner.write`
/// returns, and a delete can complete in that window; the delete rewrites the
/// row, so the swap refuses. Re-reading and retrying would find the delete's
/// tombstone and overwrite it with this write's validator — resurrecting a
/// deleted object under the lost-backing fallback, which is the exact race the
/// fence exists to stop. A refusal here means the world moved past this write,
/// and the state that moved it stands.
async fn publish_mutation_impl(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    address: &Url,
    snapshot: Option<Vec<u8>>,
    etag: &str,
) -> Result<()> {
    let key = availability_index_key(partition, address);
    // No pre-write snapshot: nothing proves this write is the newest thing to
    // touch the row, so it must not publish. Drop the row — it may still name
    // the validator this write superseded, and absent names nothing.
    let Some(snapshot) = snapshot else {
        return remove_index_off_runtime(cache, &key).await;
    };
    let new = encode_avail(etag);
    match compare_and_put_off_runtime(cache, &key, Some(snapshot.clone()), new).await {
        // The superseded body is reclaimed by `MutationGuard`, which captured
        // the validator naming it before the write-ahead clear removed the row.
        // By here the snapshot is that clear's tombstone and names nothing.
        Ok(true) => Ok(()),
        // The row moved since this write began, and what moved it is NOT
        // necessarily newer. A concurrent read-path fill republishes the
        // validator it read at ITS start, which may be the one this write just
        // superseded; a concurrent write that lost the backend race publishes
        // a validator the backend no longer holds. Neither is distinguishable
        // from a racing delete's tombstone here, and leaving any of them is the
        // stale-fallback bug this fence exists to close.
        //
        // Remove instead. An absent row names no validator and matches no
        // snapshot, so this is fail-safe in every direction: against a racing
        // delete it costs nothing (a tombstone and an absent row answer alike),
        // and against a racing fill it costs the fallback, which is degradation
        // rather than staleness.
        Ok(false) => remove_index_off_runtime(cache, &key).await,
        // The backend write has already landed, so returning here would leave
        // the row naming the validator this write superseded with no later pass
        // to correct it. A full cache disk (ENOSPC) or a busy sibling process
        // (SQLITE_BUSY) are ordinary conditions for a cache, not reasons to
        // keep serving the old body. Drop the row instead.
        Err(_) => remove_index_off_runtime(cache, &key).await,
    }
}

/// The availability index's current validator for `address`, if any. Free-form
/// twin of [`ByteCacheWrapper::last_known_validator`] so the commit-finalize path
/// is exercisable without a full wrapper.
async fn last_known_validator_impl(
    cache: &Arc<Cache>,
    partition: &str,
    address: &Url,
) -> Option<String> {
    // The row may be a tombstone; return only a live validator. Best-effort:
    // this feeds a fallback that answers only while the backend cannot, so an
    // unreadable row is one more reason to report no fallback rather than to
    // fail the caller's stat.
    read_avail(cache, partition, address)
        .await
        .ok()
        .and_then(|(_, etag)| etag)
}

/// Invalidate the availability fallback for `address` and best-effort reclaim the
/// superseded content row it names. Free-form twin of
/// [`ByteCacheWrapper::clear_latest`].
async fn clear_latest_impl(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    generations: &Mutex<GenerationMap>,
    address: &Url,
) -> Result<()> {
    bump_generation_key(generations, address.as_str());
    let key = availability_index_key(partition, address);
    for _ in 0..AVAIL_CAS_ATTEMPTS {
        let Ok((current, cur_etag)) = read_avail(cache, partition, address).await else {
            break;
        };
        // TOMBSTONE the validator (empty etag) rather than removing the row.
        // Both invalidate the fallback and both fence every concurrent fill
        // (either way the row stops matching a snapshot taken before this
        // clear), but a tombstone leaves the next read a row to snapshot
        // instead of making it re-seed one.
        // As in `publish_mutation_impl`: a write-side failure falls through to
        // the removal below rather than propagating past it. The mutation this
        // clear accompanies has already landed at the backend, so an early
        // return would leave the fallback naming a deleted object's validator.
        // The blocking task owns the reclaim with the swap, so dropping this
        // async caller detaches both steps together rather than firing a guard
        // before the still-running swap has committed.
        let previous_content_key = cur_etag
            .as_ref()
            .map(|previous| content_cache_key(partition, address, previous));
        match clear_compare_off_runtime(
            cache,
            current.clone(),
            OnTombstoneError::RemoveCurrent,
            None,
            partition,
            address,
            previous_content_key,
        )
        .await
        {
            Ok(true) => {
                return Ok(());
            }
            // The row moved under us, so whoever moved it captured this
            // validator and owns its reclaim -- `record_latest_impl`'s prune,
            // `MutationGuard::superseded`, or another clear's own reclaim.
            // Re-read and work from whatever the row names now.
            Ok(false) => continue,
            // A task-level failure means its unwind guard already reclaimed
            // the last-read body. Fall through to remove the current row and
            // reclaim whatever it actually names.
            Err(_) => break,
        }
    }
    // The row could not be read or written, or the swap never converged. An
    // invalidation must not fail open, and it must not spin: drop the row
    // outright. An absent row names no validator and matches no snapshot, so
    // this is fail-safe for the ROW in both directions.
    //
    // Remove-and-return identifies the exact row deleted under one SQLite
    // transaction, so a concurrent publisher cannot make this reclaim act on
    // an earlier observation. The detached blocking task owns both steps.
    remove_availability_and_reclaim_off_runtime(cache, &key, partition, address).await
}

/// Invalidate only the live fallback this observation actually saw.
///
/// Successful weak/unspecified validator observations are read-family evidence,
/// not backend mutations. A row that is absent or already a tombstone is
/// therefore settled and needs no nonce rotation, generation bump, fsync, or
/// SQLite transaction. For a superseded row, compare-and-tombstone its
/// exact bytes once and reclaim its content. If a strong fill publishes a different
/// row between the read and the swap, the comparison refuses and the later
/// proof wins; the read/materialize completion performs the same check again,
/// covering a publisher that races the initial stat-side settlement. Returns
/// true when the observed row has been cleared or already names no validator.
async fn clear_live_fallback_impl(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    generations: &Arc<Mutex<GenerationMap>>,
    address: &Url,
) -> Result<bool> {
    let (current, previous) = read_avail(cache, partition, address).await?;
    match (current, previous) {
        (Some(row), Some(previous)) => {
            clear_observed_fallback(
                cache,
                partition,
                generations,
                address,
                row,
                &previous,
                OnTombstoneError::RemoveCurrent,
            )
            .await
        }
        (empty, _) => {
            cache
                .confirm_lookup_unneeded(availability_index_key(partition, address), empty)
                .await?;
            Ok(true)
        }
    }
}

/// Compare-and-clear only the fallback snapshotted before the inner fetch,
/// when its validator differs from the usable but unfillable result, or when
/// it names the result's key and `stale_under_key` says the body under that
/// key is an earlier revision than the result's.
/// A publication during the fetch must survive: reading the row again here
/// would mistake the later publication for the superseded one, and a stale
/// snapshot refusal or tombstone-staging failure must neither bump
/// `generations` nor remove a concurrently published row.
async fn clear_if_superseded(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    generations: &Arc<Mutex<GenerationMap>>,
    address: &Url,
    snapshot: Option<&[u8]>,
    observed: &str,
    stale_under_key: bool,
) -> Result<bool> {
    if let Some(row) = snapshot
        && let Some(previous) = parse_avail(row)
        && (previous != observed || stale_under_key)
    {
        clear_observed_fallback(
            cache,
            partition,
            generations,
            address,
            row.to_vec(),
            &previous,
            OnTombstoneError::RemoveObserved,
        )
        .await
    } else {
        Ok(false)
    }
}

async fn clear_observed_fallback(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    generations: &Arc<Mutex<GenerationMap>>,
    address: &Url,
    current: Vec<u8>,
    previous: &str,
    on_error: OnTombstoneError,
) -> Result<bool> {
    let previous_content_key = Some(content_cache_key(partition, address, previous));
    clear_compare_off_runtime(
        cache,
        Some(current),
        on_error,
        Some(Arc::clone(generations)),
        partition,
        address,
        previous_content_key,
    )
    .await
}

/// What a committed streamed write-through tee needs to decide publication:
/// the availability row as it stood before the backend write, the validator the
/// write reported, and the generation pair the post-commit re-check compares.
struct TeeCommit<'a> {
    snapshot: Option<Vec<u8>>,
    etag: &'a str,
    current_generation: u64,
    start_generation: u64,
}

/// Publish (or discard) a committed streamed write-through tee's row based on the
/// post-commit generation re-check. When `current_generation` does not
/// match `start_generation`, a concurrent mutation landed during the commit
/// window: discard the just-committed content row and clear the availability
/// entry so the stale bytes are never published. Otherwise bump (mutation
/// semantics) and record the new validator. Free-form twin of
/// [`ByteCacheWrapper::finalize_committed_tee`], exercisable with a synchronously
/// bumped generation.
async fn finalize_committed_tee_impl(
    cache: &Arc<AvailabilityCache>,
    partition: &str,
    generations: &Mutex<GenerationMap>,
    address: &Url,
    commit: TeeCommit<'_>,
) -> Result<()> {
    let TeeCommit {
        snapshot,
        etag,
        current_generation,
        start_generation,
    } = commit;
    if current_generation != start_generation {
        // Synchronous, and it must precede the first await in this branch. The
        // generation moved, so the backend holds a validator other than `etag`
        // and no read will ever look this row up; the guard covering this write
        // reclaims the validator the write superseded, not this one. Awaiting
        // ahead of the discard lets a cancelled caller leave the committed body
        // reachable from nothing — see the test on
        // [`remove_index_off_runtime`].
        let _ = cache.remove_index(&content_cache_key(partition, address, etag));
        clear_latest_impl(cache, partition, generations, address).await
    } else {
        bump_generation_key(generations, address.as_str());
        // This tee's fill is the write's own mutation, fenced on the row as it
        // stood before the backend write.
        publish_mutation_impl(cache, partition, address, snapshot, etag).await
    }
}

/// Provisional validator dimension for a streamed write's staging key: the real
/// validator is only known from the write result, so the tee begins its
/// [`StreamingPut`](ovstorage_cache::StreamingPut) under this placeholder and
/// retargets to the post-write validator key via `commit_to`. It only names the
/// staging file's derivation and is replaced before the row is written, so it
/// never reaches the CAS index.
const PROVISIONAL_WRITE_ETAG: &str = "\u{0}pending-streamed-write";

/// Shared state between a streamed write's body-tee iterator (which spools
/// chunks as the inner write pulls them) and `streamed_write_through`'s post-
/// write commit. The tee runs on whichever thread drives the inner write, so the
/// state is behind a `Mutex`; no `await` is held across the lock.
struct WriteTeeState {
    /// The in-flight staging fill; taken (dropped) on abort so the staging file
    /// is discarded, and taken by the commit path once the write returns.
    put: Option<ovstorage_cache::StreamingPut>,
    /// Set when the body iterator reached EOF — proof the whole body flowed
    /// through the tee (an unbounded stream body only ends when the backend
    /// pulls `None`, so a successful streamed write necessarily reaches it).
    reached_eof: bool,
    /// Set on a cap breach, a staging I/O error, or a body error: the fill is
    /// abandoned and must not commit.
    aborted: bool,
}

/// Wrap a streamed write body so each chunk spools into `shared`'s staging fill
/// as it passes to the inner write. A cap breach or staging I/O error abandons
/// the fill (dropping the `StreamingPut` discards the staging file) while the
/// write's own body streams on intact; a body error marks the fill abandoned so
/// a truncated body never commits; reaching EOF records that the whole body was
/// observed. The staging write is bounded to one chunk — the body is never held
/// whole in memory.
fn write_tee_body(body: BodyStream, shared: Arc<Mutex<WriteTeeState>>) -> BodyStream {
    let mut body = body;
    BodyStream::from_iter(std::iter::from_fn(move || match body.next() {
        Some(Ok(chunk)) => {
            if let Ok(mut state) = shared.lock()
                && let Some(put) = state.put.as_mut()
            {
                #[expect(
                    clippy::disallowed_methods,
                    reason = "the write tee writes one stream chunk"
                )]
                let failed = put.write_chunk(&chunk).is_err();
                if failed {
                    // Cap breach or staging I/O error: drop the fill (discards
                    // the staging file) and keep serving the write's body.
                    state.put = None;
                    state.aborted = true;
                }
            }
            Some(Ok(chunk))
        }
        Some(Err(error)) => {
            if let Ok(mut state) = shared.lock() {
                state.put = None;
                state.aborted = true;
            }
            Some(Err(error))
        }
        None => {
            if let Ok(mut state) = shared.lock() {
                state.reached_eof = true;
            }
            None
        }
    }))
}

/// Tee `stream`'s chunks into `put` as they pass to the caller. On clean
/// completion the staged bytes are committed and the fill is recorded as the
/// address's newest validator (the availability index — pruning its
/// predecessor). A mid-stream cap breach or staging I/O error abandons the
/// fill and serves the rest of the stream unaffected; a stream error
/// (truncation) or the caller dropping the stream early (cancellation) drops
/// `put` un-committed, so no half-cached row (and no index entry) is left
/// behind. The staging writes are bounded to one chunk — the whole object is
/// never held in memory.
#[allow(clippy::too_many_arguments)]
fn tee_into_cache(
    stream: ReadStream,
    put: ovstorage_cache::StreamingPut,
    cache: Arc<AvailabilityCache>,
    partition: String,
    address: Url,
    proof: ProvenValidator,
    snapshot: Option<Vec<u8>>,
    guard: ReadGuard,
    expected_size: Option<u64>,
    registration: TeeRegistration,
    start_generation: u64,
    registrar: CommitRegistrar,
) -> ReadStream {
    use futures::StreamExt as _;
    /// The teeing context, boxed so the active variant doesn't bloat `State`
    /// (`StreamingPut` carries a hasher — see clippy `large_enum_variant`).
    struct TeeState {
        stream: ReadStream,
        put: ovstorage_cache::StreamingPut,
        cache: Arc<AvailabilityCache>,
        partition: String,
        address: Url,
        /// The validator the read proved: its key is published to the
        /// availability row, and its record is stored with the content row.
        proof: ProvenValidator,
        /// The availability row as it stood when the READ began, carried
        /// through the whole drain and published against at EOF.
        snapshot: Option<Vec<u8>>,
        /// Rides the tee rather than the call that created it: this fill
        /// completes long after `read` returned, so a scope guard there would
        /// clear the row while the stream was still healthy. Dropped when the
        /// tee ends by any route — clean EOF without a publish, a truncated or
        /// errored body, or the caller dropping the stream mid-flight.
        guard: ReadGuard,
        /// The object's declared size (`info.size`), when known: a clean EOF
        /// only commits when the staged byte count matches, so a backend that
        /// ends the stream short of `info.size` never publishes a truncated
        /// body into the CAS.
        expected_size: Option<u64>,
        /// RAII registration keeping this address's generation slot live for
        /// the duration of the tee; dropped on every terminal path so the
        /// generations map stays bounded by in-flight tees.
        registration: TeeRegistration,
        /// Mutation generation captured when the tee started; a commit is
        /// dropped if the address was mutated since.
        start_generation: u64,
        /// Records the directory holding a body this tee commits. A streamed
        /// read's body lands here rather than in `fill_and_publish`, and the
        /// registration on the way in is keyed on the stat's validator — which
        /// a redirecting backend does not supply.
        registrar: CommitRegistrar,
    }
    enum State {
        Teeing(Box<TeeState>),
        Passthrough { stream: ReadStream },
        Done,
    }
    Box::pin(futures::stream::unfold(
        State::Teeing(Box::new(TeeState {
            stream,
            put,
            cache,
            partition,
            address,
            proof,
            snapshot,
            guard,
            expected_size,
            registration,
            start_generation,
            registrar,
        })),
        |state| async move {
            match state {
                State::Teeing(mut tee) => match tee.stream.next().await {
                    Some(Ok(chunk)) => {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "the read tee writes one stream chunk"
                        )]
                        let written = tee.put.write_chunk(&chunk);
                        match written {
                            Ok(()) => Some((Ok(chunk), State::Teeing(tee))),
                            // Cap breach or staging I/O error: abandon the fill
                            // (drop discards the staging file), keep serving. The
                            // stream carries the object's *current* validator, so
                            // the availability index must not keep naming an older,
                            // now-superseded validator a later stat outage could
                            // serve as current; best-effort clear it.
                            Err(_) => {
                                let TeeState { stream, put, .. } = *tee;
                                drop(put);
                                // Dropping the rest of the state drops the guard,
                                // which clears the row this abandoned fill can no
                                // longer publish.
                                Some((Ok(chunk), State::Passthrough { stream }))
                            }
                        }
                    }
                    // Truncated/errored stream: no commit — drop discards.
                    Some(Err(error)) => Some((Err(error), State::Done)),
                    // Clean completion: publish the row, then record it as the
                    // newest validator. Both are best-effort — the caller's
                    // read already succeeded, and a superseded validator is
                    // unreachable on the strict path regardless.
                    None => {
                        let TeeState {
                            put,
                            cache,
                            partition,
                            address,
                            proof,
                            snapshot,
                            guard,
                            expected_size,
                            registration,
                            start_generation,
                            registrar,
                            ..
                        } = *tee;
                        // Only publish a fill that is (a) the full declared
                        // object — a short clean EOF is a truncated body, not a
                        // cacheable result — and (b) still current: an
                        // address mutated since the tee started must not be
                        // resurrected by this late commit. Otherwise drop
                        // `put` uncommitted.
                        let size_ok =
                            expected_size.is_none_or(|expected| put.staged_len() == expected);
                        let unmutated = registration.current() == start_generation;
                        if size_ok && unmutated {
                            // `commit` runs `sync_all` + CAS publication + a SQLite
                            // publish; run it off the runtime worker so the
                            // stream's final `poll_next` returns immediately
                            // instead of stalling on synchronous fsync.
                            let validator = proof.stored.clone();
                            let committed =
                                blocking::run(move |pool| pool.commit(put, &validator).is_ok())
                                    .await
                                    .unwrap_or(false);
                            if committed {
                                // The commit has returned and no lock is held.
                                // A streamed body is committed here rather than
                                // in `fill_and_publish`, so without this the
                                // directory holding it is watched only where the
                                // pre-read registration already covered it, and
                                // that one turns on the inner `stat` rather than
                                // on a body reaching the cache.
                                registrar.note_cached(&address);
                                // Publish against the READ-start snapshot the
                                // tee carried, not a fresh read of the row: the
                                // generation check only covers mutations that
                                // landed after `inner.read` returned, and a
                                // delete completing while it was still pending
                                // bumps no registration.
                                let _ = record_latest_guarded_impl(
                                    &cache,
                                    &partition,
                                    &address,
                                    snapshot,
                                    proof.etag(),
                                    Some(guard),
                                )
                                .await;
                            }
                        }
                        // Every other route out -- a short body, a failed
                        // commit, a mutation during the tee -- drops the guard,
                        // which clears the row this fill cannot publish.
                        None
                    }
                },
                State::Passthrough { mut stream } => stream
                    .next()
                    .await
                    .map(|item| (item, State::Passthrough { stream })),
                State::Done => None,
            }
        },
    ))
}

#[async_trait]
impl Layer for ByteCacheWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    /// Slots with no byte-cache interaction delegate to `inner` via the trait
    /// defaults.
    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        self.inner_layer()?.root_info_for_cached(url, cx)
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    /// Forward down the chain first — as far as the default forward reaches;
    /// a plugin boundary stops it — then clear this cache's subtree
    /// (bottom-up; see [`Layer::invalidate_cached_subtree`] and
    /// [`Self::sweep_cached_subtree`]).
    fn invalidate_cached_subtree(&self, prefix: &Url) {
        // `warn` on a failed clear: this entry is a caller's own sweep, so the
        // line fires once per call the caller made.
        self.sweep_cached_subtree(prefix, false);
    }

    async fn add_connection(
        &self,
        request: Request<LayerConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let result = self.inner.add_connection(request, cancel).await;
        self.in_place_roots.lock().unwrap().clear();
        result
    }

    async fn replace_connection(
        &self,
        request: Request<ReplaceConnectionRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<Connection> {
        let result = self.inner.replace_connection(request, cancel).await;
        self.in_place_roots.lock().unwrap().clear();
        result
    }

    async fn remove_connection(
        &self,
        key: Request<ConnectionKey>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let result = self.inner.remove_connection(key, cancel).await;
        self.in_place_roots.lock().unwrap().clear();
        result
    }

    fn supports_buffered_write_capture(&self) -> bool {
        self.inner.supports_buffered_write_capture()
    }

    /// Forwards exactly as the trait default does, and records the scope of a
    /// stat that produced a metadata-cache entry below — including a negative
    /// one, which the layer below caches as a live entry.
    ///
    /// This layer caches no metadata, but in the shipped `byte_cache` over
    /// `metadata_cache` composition it is the layer that owns the notification
    /// drains — its watch pull fires both caches' invalidation hooks — so it is
    /// also the layer that has to observe what the stack reads. Without this,
    /// a stack whose `watch_invalidation` is set on the byte layer alone would
    /// leave every metadata row the caller's own `stat`s filled unwatched.
    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        let watching =
            self.watch_state.watches() && crate::routing::stat_is_cacheable(&request.input.address);
        let address = request.input.address.clone();
        // The inner stat consumes the request. Only retain routing context
        // when a strong result could still promote the route.
        let anonymous = request
            .extensions
            .get(ext::RESOLVED_OAUTH_CREDENTIAL)
            .is_none();
        let can_promote =
            anonymous && self.route_validators.lookup(&address) != Some(RouteValidator::Strong);
        let discovery_extensions = can_promote.then(|| request.extensions.clone());
        let info = self.inner.stat(request, cancel.clone()).await;
        if anonymous && info.as_ref().is_ok_and(lacks_strong_validator) {
            self.route_validators.note_untrusted_validator(&address);
        } else if let Some(extensions) = discovery_extensions
            && let Ok(observed) = &info
            && ProvenValidator::proved(observed).is_some()
        {
            self.identify_route_evidence(&address, &extensions, RouteValidator::Strong, cancel)
                .await?;
        }
        // `NotFound` counts, which is why this does not exit through `?`. The
        // metadata layer below caches a list-backed negative as a live entry and
        // *then* answers `NotFound`, so returning early would leave the parent
        // listing that produced the answer unwatched — and with the root watch
        // refused, an object created afterwards stays invisible behind that
        // listing until the metadata cache's TTL expires it, thirty seconds by
        // default. Bounded, unlike the byte cache, which has no TTL at all —
        // but a watch is what makes it prompt.
        //
        // A backend's own `NotFound` is indistinguishable from that one here and
        // registers too. Deliberate: it costs one candidate slot for a directory
        // that may hold nothing, which is the cost the `read` path already
        // accepts for a fill that caches nothing, and the alternative —
        // registering before forwarding — spends that slot on every failed stat
        // rather than on the negative answers alone.
        let registers = match &info {
            Ok(_) => true,
            Err(error) => error.code() == ErrorCode::NotFound,
        };
        if watching && registers {
            self.watch_state.note_cached(&address);
        }
        info
    }

    /// Forwards exactly as the trait default does, and records the scope of a
    /// listing that MAY have produced a metadata-cache entry below. See
    /// [`Self::stat`] for why this layer observes reads it does not itself
    /// cache.
    ///
    /// "May" is the honest word and the difference matters. This layer applies
    /// the cacheability predicate; only the metadata layer knows whether its
    /// cache retained anything, because `MetadataCache::insert` drops a payload
    /// larger than the whole budget. So in a byte-over-metadata stack — where
    /// this layer owns the drain and the metadata layer's own registry is off —
    /// a listing too large to store still registers a candidate here.
    ///
    /// Left that way deliberately, on this file's standing asymmetry: an
    /// unnecessary candidate costs one of `MAX_CANDIDATE_SCOPES` and a probe,
    /// both recoverable, while a missing one costs entries that the byte cache
    /// never expires. Narrowing it would need this layer to ask the layer below
    /// what it kept, which is a query the `Layer` trait does not have and should
    /// not grow for this. `MetadataCacheWrapper::store_list` makes the tighter
    /// choice where it CAN be made — when the metadata layer owns the registry.
    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        let watching = self.watch_state.watches()
            && crate::routing::list_is_cacheable(&request.input.prefix, &request.input.options);
        let prefix = watching.then(|| request.input.prefix.clone());
        let stream = self.inner.list_stream(request, cancel).await?;
        let Some(prefix) = prefix else {
            return Ok(stream);
        };
        // The scope is registered only once the listing has run to its natural
        // end, mirroring when the metadata layer below could have stored a
        // row. Nothing is retained for that: the completion hook needs only
        // the prefix.
        let registrar = self.watch_state.registrar();
        Ok(Box::pin(crate::listing::CompletionListStream::new(
            stream,
            0,
            move |_items| registrar.note_cached(&prefix),
        )))
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        // A broker-resolved OAuth credential can make the representation vary
        // by principal even when the origin reuses one validator for every
        // caller. This cache's content and availability keys are deliberately
        // principal-agnostic, so such reads must neither consult nor populate
        // it. Delegate before even issuing the validator `stat`: otherwise a
        // cached body from another principal could answer under a shared ETag
        // or through the lost-backing fallback.
        if request
            .extensions
            .get(ext::RESOLVED_OAUTH_CREDENTIAL)
            .is_some()
        {
            return self.inner.read(request, cancel).await;
        }
        let address = request.input.address.clone();
        let (in_place, cached_non_in_place) = self.reads_in_place(&request, cancel.clone()).await?;
        if in_place {
            return self.inner.read(request, cancel).await;
        }
        if self.range_fill.is_some() && request.input.options.range.is_some() {
            return self.read_range_with_fill(request, cancel).await;
        }
        // With the default range policy, ranged reads can look up a cached
        // full object but never fill it; a pinned range is served only when
        // the current strong stat proves the pin. Whole-object reads can use
        // and fill the cache when unpinned or when the pin is proved.
        // `read_bytes` sets this to request a fully buffered result, so a
        // whole-object streamed/delegated miss can be buffered here and cached.
        // Streaming callers don't set it; their whole-object reads retain the
        // un-buffered `Stream`/`LocalDelegate` form.
        let to_bytes = request.extensions.get(READ_TO_BYTES_EXTENSION).is_some();
        // The broker opts into leased CAS copies through `warm_delegates`.
        let warm = self.warm_delegates;
        let range = request.input.options.range.as_ref();
        let whole_object = range.is_none();
        let max_bytes = request.input.options.max_bytes;
        // Validator-checked lookup: whole objects accept weak identities;
        // ranged hits below separately require a current strong etag.
        let probe = if self.skips_validator_stat(&address) {
            ValidatorProbe::skipped()
        } else {
            self.lookup_etag(&request.extensions, &address, cancel.clone())
                .await?
        };
        let root = if whole_object {
            self.identify_validator_route(&request, &probe, cancel.clone())
                .await?
        } else {
            // The default range path can return a hit before fetching a body.
            if probe
                .observed_info
                .as_ref()
                .and_then(ProvenValidator::proved)
                .is_some()
            {
                self.identify_route_evidence(
                    &address,
                    &request.extensions,
                    RouteValidator::Strong,
                    cancel.clone(),
                )
                .await?;
            }
            None
        };
        let if_match = request.input.options.if_match.clone();
        let cacheable = whole_object && pin_admits(if_match.as_deref(), &probe);
        let snapshot_fence = probe.snapshot_fence;
        let untrusted_stat_settled = probe.untrusted_stat_settled;
        let observed_info = probe.observed_info;
        // Ranges need a current strong stat observation. The last-known
        // validator from an outage is reserved for unpinned whole-object
        // fallback. A refused pin must not select a cached entry.
        let validator = probe.validator.filter(|key| {
            cacheable
                || (!whole_object
                    && observed_info
                        .as_ref()
                        .and_then(ProvenValidator::proved)
                        .is_some()
                    && if_match
                        .as_deref()
                        .is_none_or(|pin| ProvenValidator::strong_key(pin) == *key))
        });
        // Registered on the way in, for the entry the inner `stat` leaves in
        // the metadata cache below: that row exists whether or not this read
        // goes on to publish a body, and in the shipped composition this layer
        // is the only one observing on its behalf. The body's own registration
        // is in `fill_and_publish`, which is the only place that knows an entry
        // was committed. Registering here for a read that ends up caching
        // nothing costs a candidate slot; not registering a row that is cached
        // costs an entry nothing will ever invalidate.
        //
        // On this validating path, whole-object requests and ranges probe stat,
        // including a mismatched or unprovable whole-object pin. Register its
        // metadata row when the stat was not refused, independently of whether
        // this request can use the byte cache.
        //
        // Gating on the validator withholds registration from every unversioned
        // route, and the row the sentence above is about is stored either way —
        // the metadata layer caches a `Stat` for any cacheable address. A
        // backend that returns no etag is exactly the one whose rows a watch has
        // to invalidate, since there is no validator to catch the change on
        // read.
        //
        // Request shape alone cannot establish registration: a refused stat
        // leaves no metadata row and must not let the caller choose a directory
        // for the credential-free drain.
        if probe.registers {
            self.watch_state.note_cached(&address);
        }
        // A row the stat showed to hold an earlier revision under the key this
        // read looks up, for the fallback retirement after the inner read.
        let mut contradicted = None;
        if let Some(etag) = &validator {
            let etag = etag.clone();
            if let Some(range) = range {
                if let Some(lookup) = self.cache.lookup(&self.cache_key(&address, &etag))?
                    && let Ok(info) = hit_info(
                        address.clone(),
                        &lookup.entry,
                        &etag,
                        observed_info.as_ref(),
                    )
                {
                    if to_bytes {
                        // Pin the full CAS blob until the window read completes.
                        let _lease = lookup.lease;
                        let bytes = read_cached_range(
                            &lookup.entry.path,
                            lookup.entry.size,
                            range,
                            max_bytes,
                        )
                        .await?;
                        return Ok(ReadResult::Bytes { bytes, info });
                    }
                    let stream = stream_cached_range(
                        &lookup.entry.path,
                        lookup.entry.size,
                        range,
                        lookup.lease,
                    )
                    .await?;
                    return Ok(ReadResult::Stream { stream, info });
                }
            } else if to_bytes {
                // A buffering caller (`read_bytes`, marked by `to_bytes`) gets a
                // whole-object `Bytes` result on a hit. Streaming callers — the
                // broker among them, which sets no per-request hint — fall to the
                // leased-delegate branch below and never re-materialize the object
                // into one allocation.
                if let Some(object) = self
                    .cache
                    .get_entry_async(&self.cache_key(&address, &etag))
                    .await?
                {
                    match hit_info(
                        address.clone(),
                        &object.entry,
                        &etag,
                        observed_info.as_ref(),
                    ) {
                        Ok(info) => {
                            return Ok(ReadResult::Bytes {
                                bytes: object.bytes,
                                info,
                            });
                        }
                        Err(refusal) => contradicted = refusal,
                    }
                }
            } else if let Some(lookup) = self.cache.lookup(&self.cache_key(&address, &etag))? {
                match hit_info(
                    address.clone(),
                    &lookup.entry,
                    &etag,
                    observed_info.as_ref(),
                ) {
                    Ok(info) => {
                        // A non-buffering caller (`read_stream`) must not have the
                        // whole object re-materialized into one `Bytes` allocation on
                        // a hit. Hand back a leased on-disk delegate the caller can
                        // read chunk-bounded. Follow-up: an async, file-backed chunk
                        // stream — `lookup`'s verify-read is sync.
                        let guard = lookup
                            .lease
                            .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>);
                        return Ok(ReadResult::LocalDelegate(LocalDelegate {
                            path: lookup.entry.path,
                            info,
                            guard,
                        }));
                    }
                    Err(refusal) => contradicted = refusal,
                }
            }
        }
        // Snapshot the availability row BEFORE the inner read: a fill
        // publishes its validator only against these exact bytes, so any
        // mutation landing during the read fences it out.
        //
        // Gated on the read being cacheable and the stat not having explicitly
        // disproved trusted-validator caching. The publish below is gated on
        // the READ's validator, and the two are not always the same backend
        // answer: a redirecting backend can name a strong version on its read
        // while its stat names none, so an ABSENT stat validator still permits
        // a fence for an unpinned request. A present etag without a usable
        // whole-object validator suppresses the fence, avoiding cache writes on
        // every read from that backend. A usable result may still fill its
        // content row, but cannot safely publish availability without a
        // read-start snapshot.
        //
        // Snapshotting an absent row SEEDS it, so the exits that will never
        // publish against that seed take it back: the read's own error path,
        // and a read that proves no validator. A read of an address that does
        // not exist would otherwise leave a row and a CAS blob behind for a
        // path that was only ever probed -- an asset resolver walking candidate
        // paths could leave one of each per miss below the eviction target.
        // The guard clears the row on exits that prove a validator.
        let result_context = (root.is_none() && validator.is_none())
            .then(|| (request.extensions.clone(), cancel.clone()));
        let refresh_context =
            cached_non_in_place.then(|| (request.extensions.clone(), cancel.clone()));
        let snapshot = if cacheable && snapshot_fence {
            self.snapshot(&address).await
        } else {
            None
        };
        let read_started_at = self.fill_now();
        let result = match self.inner.read(request, cancel).await {
            Ok(result) => result,
            Err(error) => {
                self.discard_unused_seed(&address, snapshot.as_deref())
                    .await;
                return Err(error);
            }
        };
        if let Some((extensions, refresh_cancel)) = refresh_context
            && matches!(&result, ReadResult::LocalDelegate(local) if local.guard.is_none())
            && self
                .refresh_in_place_root(&address, &extensions, refresh_cancel)
                .await?
        {
            self.discard_unused_seed(&address, snapshot.as_deref())
                .await;
            return Ok(result);
        }
        // ONE guard over every arm below, armed the moment the read proves a
        // validator. Arming inside each arm instead would leave the arms that
        // fill nothing -- over-cap results, a refused streaming fill, a
        // pass-through delegate, a body that failed to buffer -- silently
        // exempt, and those exits have proven the index's validator superseded
        // just as surely as the ones that fill. Any arm that does not publish
        // now clears by dropping this.
        //
        // Mismatched or unprovable pins and ranged reads never fill and stay
        // outside this guard.
        // Ranged reads participate only in validator-checked lookup; clearing
        // after every ranged miss would empty the fallback under exactly the
        // range-heavy traffic it exists to serve.
        let observed_proof = if cacheable {
            result_info(&result).and_then(ProvenValidator::whole)
        } else {
            None
        };
        let fill_proof = if cacheable {
            result_info(&result)
                .and_then(|info| ProvenValidator::whole_for_fill(info, read_started_at))
        } else {
            None
        };
        if observed_proof.is_none() && cacheable {
            self.report_fill_skip(
                &address,
                result_info(&result),
                matches!(&result, ReadResult::LocalDelegate(local) if local.guard.is_none()),
            );
        } else if observed_proof.is_some() && fill_proof.is_none() {
            tracing::debug!(
                address = %trace_address(&address),
                "byte cache skipped the fill: the validator's mtime cannot be recorded, or the implicit size+mtime validator is too recent"
            );
        }
        let observed_proof =
            observed_proof.filter(|proof| result_honours_pin(if_match.as_deref(), proof));
        let proof = fill_proof.filter(|proof| result_honours_pin(if_match.as_deref(), proof));
        let mut guard = proof.as_ref().map(|proof| {
            ReadGuard::arm(
                &self.cache,
                &self.partition,
                &address,
                proof,
                snapshot.as_deref(),
            )
        });
        let evidence = if whole_object {
            route_evidence(observed_info.as_ref(), result_info(&result))
        } else if result_context.is_some() {
            // A ranged result can contribute strong result evidence.
            route_evidence(None, result_info(&result))
        } else {
            None
        };
        self.finish_route_observation(&address, root, evidence, result_context)
            .await?;
        if observed_info.as_ref().is_some_and(lacks_strong_validator)
            || result_info(&result).is_some_and(lacks_strong_validator)
        {
            self.route_validators.note_untrusted_validator(&address);
        }
        // No validator: nothing below can publish, and no guard is armed to
        // clear on the way out.
        //
        // A present unusable validator supersedes a prior fallback, whereas
        // missing metadata says nothing about it. Do not repeat a settlement
        // already performed by stat: a newer publication may have landed.
        //
        // A result that keeps the key of a row the stat contradicted, and
        // confirms the contradiction, supersedes that row too.
        if proof.is_none() {
            if let Some(observed) = &observed_proof {
                let stale_under_key = contradicted.as_ref().is_some_and(|contradicted| {
                    result_info(&result)
                        .is_some_and(|info| contradicted.confirmed_by(observed.etag(), info))
                });
                let _ = self
                    .clear_superseded_fallback(
                        &address,
                        snapshot.as_deref(),
                        observed.etag(),
                        stale_under_key,
                    )
                    .await;
                self.discard_unused_seed(&address, snapshot.as_deref())
                    .await;
            } else if !untrusted_stat_settled {
                let reported = if cacheable {
                    result_info(&result)
                } else {
                    None
                };
                self.settle_without_validator(&address, reported, snapshot.as_deref())
                    .await;
            }
        }
        match result {
            ReadResult::Bytes { mut bytes, info } => {
                // Fill only under the result's own usable validator. The
                // per-object cap gates the byte-path fill too, or an over-cap
                // object returned as `Bytes` would bypass the broker's
                // cache-DoS gate. An implicit result whose bytes disagree
                // with its declared size is served uncached, and the guard
                // clears.
                if let Some(proof) = &proof {
                    self.fill_and_publish(&address, proof, &mut bytes, snapshot, &mut guard, None)
                        .await?;
                    // Over-cap: this validator can't be retained, and the index
                    // may still name an older, now-superseded one. Dropping the
                    // guard clears it, so a later stat outage under
                    // `lost_backing_fallback` cannot serve bytes this read just
                    // proved stale.
                }
                Ok(ReadResult::Bytes { bytes, info })
            }
            // For a buffering `read_bytes`, materialize the stream / local
            // delegate to bytes and fill the cache, so a redirected, streaming,
            // or delegated read warms the
            // cache instead of re-fetching on every call.
            ReadResult::Stream { stream, info } if cacheable && to_bytes => {
                let mut bytes = buffer_read_stream(stream, max_bytes).await?;
                if let Some(proof) = &proof {
                    self.fill_and_publish(&address, proof, &mut bytes, snapshot, &mut guard, None)
                        .await?;
                }
                Ok(ReadResult::Bytes { bytes, info })
            }
            // Stream-tee fill: a streaming caller's object
            // streams through to the caller while chunks spool to a cache
            // staging file, committed only on clean completion and capped by
            // `max_object_bytes`. On commit the fill is recorded as the newest
            // validator (availability index). A stream without a usable
            // validator passes through with the DEBUG reason emitted above.
            ReadResult::Stream { stream, info } if cacheable => {
                match proof.as_ref() {
                    Some(proof) => match self.cache.begin_streaming_put(
                        &self.cache_key(&address, proof.etag()),
                        self.max_object_bytes,
                    ) {
                        Ok(put) => {
                            // The guard travels with the tee, not this call:
                            // the fill finishes after `read` returns. Taking it
                            // here keeps this arm from clearing on return.
                            let Some(guard) = guard.take() else {
                                unreachable!("a proven validator armed the guard above");
                            };
                            // Register this tee against the address's generation
                            // slot for its whole lifetime; the handle bumps the
                            // refcount now and drops it on every terminal path,
                            // keeping the generations map bounded.
                            let (registration, start_generation) =
                                TeeRegistration::register(self.generations.clone(), &address).await;
                            Ok(ReadResult::Stream {
                                stream: tee_into_cache(
                                    stream,
                                    put,
                                    self.cache.clone(),
                                    self.partition.clone(),
                                    address.clone(),
                                    proof.clone(),
                                    snapshot,
                                    guard,
                                    info.size,
                                    registration,
                                    start_generation,
                                    self.watch_state.registrar(),
                                ),
                                info,
                            })
                        }
                        // `begin_streaming_put` failed: an unwritable cache
                        // (read-only), OR — on a writable cache — fill-slot /
                        // staging-byte exhaustion. In the latter case the
                        // availability index may still name an older validator this
                        // newer read supersedes, so a later stat outage under
                        // `lost_backing_fallback` could serve the stale bytes.
                        // Best-effort clear before serving uncached; a no-op
                        // on the unwritable-cache case where clearing is impossible.
                        Err(_) => {
                            let _ = self.clear_latest(&address).await;
                            Ok(ReadResult::Stream { stream, info })
                        }
                    },
                    None => Ok(ReadResult::Stream { stream, info }),
                }
            }
            // Broker warming spools the file into the CAS under
            // `max_object_bytes` and returns a leased delegate on a successful fill.
            // The guard moves into the warm, as it does into the stream tee:
            // the publish happens in there, so leaving one armed out here would
            // clear the row that publish just wrote.
            ReadResult::LocalDelegate(local) if cacheable && warm => {
                match (proof.as_ref(), guard.take()) {
                    (Some(proof), Some(guard)) => {
                        self.warm_delegate(&address, local, proof, snapshot, guard)
                            .await
                    }
                    // No proven validator, so nothing to warm under and no row
                    // to protect; `proof` gates both.
                    _ => Ok(ReadResult::LocalDelegate(local)),
                }
            }
            // `read_bytes` over a local delegate: the caller wants `Bytes`. The
            // cap is checked **pre-read** from the delegate size, so an
            // over-cap object errors without slurping the whole file.
            ReadResult::LocalDelegate(local) if cacheable && to_bytes => {
                if let Some(cap) = max_bytes
                    && delegate_size(&local).await > cap
                {
                    return Err(crate::read_helpers::read_bytes_max_bytes_error(cap));
                }
                let mut bytes = tokio::fs::read(&local.path)
                    .await
                    .map_err(|error| Error::new(ErrorCode::Internal, error.to_string()))?;
                // Post-read double-check: the pre-read size is only a metadata
                // estimate (and falls back to 0 when the stat fails), and the
                // file can grow between the stat and the read, so re-enforce the
                // caller's `max_bytes` against the bytes actually read.
                if let Some(cap) = max_bytes
                    && bytes.len() as u64 > cap
                {
                    return Err(crate::read_helpers::read_bytes_max_bytes_error(cap));
                }
                if let Some(proof) = &proof {
                    self.fill_and_publish(&address, proof, &mut bytes, snapshot, &mut guard, None)
                        .await?;
                }
                Ok(ReadResult::Bytes {
                    bytes,
                    info: local.info,
                })
            }
            // With warming disabled, ordinary unbuffered delegate misses
            // return the backend's delegate. Any guard still armed here settles the
            // availability row as this result passes through.
            other => Ok(other),
        }
    }

    async fn materialize(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        // `materialize` shares the same principal-agnostic content and
        // availability indexes as `read`, so credentialed requests take the
        // same complete bypass (lookup, fallback, and fill).
        if request
            .extensions
            .get(ext::RESOLVED_OAUTH_CREDENTIAL)
            .is_some()
        {
            return self.inner.materialize(request, cancel).await;
        }
        let address = request.input.address.clone();
        let (in_place, cached_non_in_place) = self.reads_in_place(&request, cancel.clone()).await?;
        if in_place {
            return self.inner.materialize(request, cancel).await;
        }
        let whole_object = request.input.options.range.is_none();
        let probe = if !whole_object {
            ValidatorProbe::silent()
        } else if self.skips_validator_stat(&address) {
            ValidatorProbe::skipped()
        } else {
            self.lookup_etag(&request.extensions, &address, cancel.clone())
                .await?
        };
        let root = if whole_object {
            self.identify_validator_route(&request, &probe, cancel.clone())
                .await?
        } else {
            None
        };
        let if_match = request.input.options.if_match.clone();
        let cacheable = whole_object && pin_admits(if_match.as_deref(), &probe);
        let snapshot_fence = probe.snapshot_fence;
        let untrusted_stat_settled = probe.untrusted_stat_settled;
        let observed_info = probe.observed_info;
        let validator = if cacheable { probe.validator } else { None };
        // See `read`: registered for the metadata row the inner `stat` leaves
        // below, independently of pin admission and only where that stat did
        // not refuse this address — the body's own registration is at commit.
        if whole_object && probe.registers {
            self.watch_state.note_cached(&address);
        }
        // See `read`: a row the stat contradicted, for the retirement below.
        let mut contradicted = None;
        if let Some(etag) = validator.as_deref()
            && let Some(lookup) = self.cache.lookup(&self.cache_key(&address, etag))?
        {
            match hit_info(address.clone(), &lookup.entry, etag, observed_info.as_ref()) {
                Ok(info) => {
                    let guard = lookup
                        .lease
                        .map(|lease| Arc::new(lease) as Arc<dyn Send + Sync>);
                    return Ok(LocalDelegate {
                        path: lookup.entry.path,
                        info,
                        guard,
                    });
                }
                Err(refusal) => contradicted = refusal,
            }
        }
        // Snapshot the availability row BEFORE the fetch so a `clear_latest`
        // landing during `inner.materialize` fences the publish below:
        // materialize is a read-family op with no preceding mutation and no S2
        // generation guard, so a post-fetch snapshot would miss the race.
        // Gated as in `read`: for an unpinned request, an absent stat validator
        // still permits a usable staged result, while a present unusable stat
        // validator suppresses the tombstone seed. A usable staged result may
        // still fill the strict content row, but cannot safely publish the
        // availability row without that read-start fence.
        // Snapshotting an absent row seeds it, so the exits that never publish
        // take the seed back.
        let result_context = (whole_object && root.is_none() && validator.is_none())
            .then(|| (request.extensions.clone(), cancel.clone()));
        let refresh_context =
            cached_non_in_place.then(|| (request.extensions.clone(), cancel.clone()));
        let snapshot = if cacheable && snapshot_fence {
            self.snapshot(&address).await
        } else {
            None
        };
        let read_started_at = self.fill_now();
        let mut local = match self.inner.materialize(request, cancel).await {
            Ok(local) => local,
            Err(error) => {
                self.discard_unused_seed(&address, snapshot.as_deref())
                    .await;
                return Err(error);
            }
        };
        if let Some((extensions, refresh_cancel)) = refresh_context
            && local.guard.is_none()
            && self
                .refresh_in_place_root(&address, &extensions, refresh_cancel)
                .await?
        {
            self.discard_unused_seed(&address, snapshot.as_deref())
                .await;
            return Ok(local);
        }
        // Fill only under the staged result's own usable validator. NOTE: unlike
        // the read-path fills, this spool is NOT gated by `max_object_bytes` —
        // the delegate is already on disk, so the cap (a DoS gate against
        // *fetching* oversize objects into the CAS) is less load-bearing here,
        // but a bespoke host wiring the cap should decide
        // whether materialize fills are also capped for cache-disk budgeting.
        let observed_proof = if cacheable {
            ProvenValidator::whole(&local.info)
        } else {
            None
        };
        let fill_proof = if cacheable {
            ProvenValidator::whole_for_fill(&local.info, read_started_at)
        } else {
            None
        };
        if observed_proof.is_none() && cacheable {
            self.report_fill_skip(&address, Some(&local.info), local.guard.is_none());
        } else if observed_proof.is_some() && fill_proof.is_none() {
            tracing::debug!(
                address = %trace_address(&address),
                "byte cache skipped the fill: the validator's mtime cannot be recorded, or the implicit size+mtime validator is too recent"
            );
        }
        let observed_proof =
            observed_proof.filter(|proof| result_honours_pin(if_match.as_deref(), proof));
        let proof = fill_proof.filter(|proof| result_honours_pin(if_match.as_deref(), proof));
        let fence = proof.as_ref().map(|proof| {
            ReadGuard::arm(
                &self.cache,
                &self.partition,
                &address,
                proof,
                snapshot.as_deref(),
            )
        });
        if whole_object {
            let evidence = route_evidence(observed_info.as_ref(), Some(&local.info));
            self.finish_route_observation(&address, root, evidence, result_context)
                .await?;
        }
        if observed_info.as_ref().is_some_and(lacks_strong_validator)
            || lacks_strong_validator(&local.info)
        {
            self.route_validators.note_untrusted_validator(&address);
        }
        // Nothing will publish against the seed, and no guard is armed to clear
        // it. As in `read`, a present unusable validator supersedes the row;
        // missing validator metadata does not.
        // A successful untrusted stat has already performed that settlement;
        // do not let completion erase a newer strong publication.
        if proof.is_none() {
            if let Some(observed) = &observed_proof {
                let stale_under_key = contradicted.as_ref().is_some_and(|contradicted| {
                    contradicted.confirmed_by(observed.etag(), &local.info)
                });
                let _ = self
                    .clear_superseded_fallback(
                        &address,
                        snapshot.as_deref(),
                        observed.etag(),
                        stale_under_key,
                    )
                    .await;
                self.discard_unused_seed(&address, snapshot.as_deref())
                    .await;
            } else if !untrusted_stat_settled {
                let reported = if cacheable { Some(&local.info) } else { None };
                self.settle_without_validator(&address, reported, snapshot.as_deref())
                    .await;
            }
        }
        if let Some(proof) = proof {
            let etag = proof.etag().to_string();
            // A failed spool degrades to the delegate the backend staged
            // rather than failing a materialize it already answered; the guard
            // clears on the way out.
            let (put, fence) = self
                .spool_delegate(&address, &proof, &mut local, fence)
                .await;
            let Ok(put) = put else {
                return Ok(local);
            };
            // Only hand back the CAS copy when a real lease was minted, as
            // `warm_delegate` already does. An object larger than the cache
            // budget is published and then evicted by its own fill, so
            // `put_path_and_lease` returns no lease and `put.entry.path` names
            // a file that is already gone. `materialize` exists for callers
            // that open or mmap the path directly, so returning a stale one
            // reports success and fails at their open; without a lease there is
            // no promise the file stays readable, and the delegate the backend
            // staged is the only answer that holds.
            let Some(lease) = put.lease else {
                return Ok(local);
            };
            let _ = self.record_latest(&address, snapshot, &etag, fence).await;
            // The commit point, as distinct from the registration on the way in
            // above, which is gated on the inner `stat` not having refused the
            // address: `spool_delegate` registered the leased body inside its
            // job, so a caller dropped during the spool still nominates it.
            Ok(LocalDelegate {
                path: put.entry.path,
                info: local.info,
                guard: Some(Arc::new(lease) as Arc<dyn Send + Sync>),
            })
        } else {
            Ok(local)
        }
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        match &request.input.body {
            Body::Bytes(_) => return self.buffered_write_through(request, cancel).await,
            Body::Stream(_) => return self.streamed_write_through(request, cancel, false).await,
            Body::LocalFile(_) => {}
        }
        let address = request.input.address.clone();
        // A `LocalFile` body leaves no observable bytes, so invalidate the
        // superseded availability entry after the backend accepts the write.
        // Mutation discipline: armed BEFORE the backend write, which also
        // clears the row write-ahead. A failed write is ambiguous -- it can
        // have committed server-side before the error reached us -- so every
        // exit from here that does not reach an explicit publish or clear
        // invalidates.
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        let result = self.inner.write(request, cancel).await?;
        self.clear_latest(&address).await?;
        guard.disarm(None);
        Ok(result)
    }

    async fn write_stream(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        match &request.input.body {
            Body::Stream(_) => return self.streamed_write_through(request, cancel, true).await,
            Body::Bytes(_) | Body::LocalFile(_) => {}
        }
        let address = request.input.address.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        let result = self.inner.write_stream(request, cancel).await?;
        self.clear_latest(&address).await?;
        guard.disarm(None);
        Ok(result)
    }

    async fn continue_write(
        &self,
        request: Request<ContinueWriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let address = request.input.address.clone();
        let has_results = !request.input.results.results.is_empty();
        // A failed `continue_write` is ambiguous like any other mutation.
        // Guard the address and its children across the inner continuation.
        let guard =
            MutationGuard::arm_with_restore(&self.cache, &self.partition, &address, true).await;
        let subtree_guard =
            SubtreeClear::arm(&self.cache, &self.partition, &self.generations, &address);
        let step = self.inner.continue_write(request, cancel).await?;
        if matches!(step, WriteStep::Done(_)) {
            // Done finalizes a redirected write or a redirected directory copy,
            // whose children land under this address. Sweep the subtree like
            // `copy`'s destination. Both invalidations run even if the first fails.
            let cleared = self.clear_latest(&address).await;
            let subtree = subtree_guard.sweep(SubtreeSweep::Invalidate).await;
            cleared.and(subtree)?;
            subtree_guard.disarm();
            guard.disarm(None);
        } else {
            // Redirected directory copies stage the destination and its
            // children until Done. Executing the returned batch and then
            // abandoning is safe because a redirect step publishes nothing.
            // Sweeping reported results is defence in depth for a plugin that
            // publishes children early; it cannot cover the returned batch
            // without a subsequent continue_write. An empty results batch
            // leaves the subtree untouched.
            if has_results {
                // A sweep failure intentionally fails the step, as on Done,
                // and leaves both guards armed to retry cleanup on drop.
                subtree_guard.sweep(SubtreeSweep::RedirectChildren).await?;
            }
            subtree_guard.disarm();
            guard.disarm_unchanged().await;
        }
        Ok(step)
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let address = request.input.address.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        self.inner.delete(request, cancel).await?;
        self.clear_latest(&address).await?;
        guard.disarm(None);
        Ok(())
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        let destination = request.input.destination.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &destination).await;
        let subtree_guard = SubtreeClear::arm(
            &self.cache,
            &self.partition,
            &self.generations,
            &destination,
        );
        let result = self.inner.copy(request, cancel).await?;
        // Both invalidations run even if the first fails; the row and subtree
        // guards cover inner errors and dropped futures before they complete.
        let cleared = self.clear_latest(&destination).await;
        // A directory-shaped copy lands children under the destination too.
        let subtree = subtree_guard.sweep(SubtreeSweep::Invalidate).await;
        cleared.and(subtree)?;
        subtree_guard.disarm();
        guard.disarm(None);
        Ok(result)
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let source = request.input.source.clone();
        let destination = request.input.destination.clone();
        // Guard both the row and child prefix of each address the rename
        // changes, including on inner errors and dropped futures.
        let source_guard = MutationGuard::arm(&self.cache, &self.partition, &source).await;
        let destination_guard =
            MutationGuard::arm(&self.cache, &self.partition, &destination).await;
        let source_subtree_guard =
            SubtreeClear::arm(&self.cache, &self.partition, &self.generations, &source);
        let destination_subtree_guard = SubtreeClear::arm(
            &self.cache,
            &self.partition,
            &self.generations,
            &destination,
        );
        self.inner.rename(request, cancel).await?;
        // The backend rename has committed, and it changed FOUR scopes. Every
        // one is invalidated even if an earlier one fails: a `?` between them
        // would skip the rest, leaving (for instance) the destination still
        // naming the validator it held before the rename overwrote it. The
        // first error is reported after all of them have been attempted.
        let source_cleared = self.clear_latest(&source).await;
        let destination_cleared = self.clear_latest(&destination).await;
        // Directory-shaped renames move the children too.
        let source_subtree = source_subtree_guard.sweep(SubtreeSweep::Invalidate).await;
        let destination_subtree = destination_subtree_guard
            .sweep(SubtreeSweep::Invalidate)
            .await;
        source_cleared
            .and(destination_cleared)
            .and(source_subtree)
            .and(destination_subtree)?;
        source_subtree_guard.disarm();
        destination_subtree_guard.disarm();
        source_guard.disarm(None);
        destination_guard.disarm(None);
        Ok(())
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        let address = request.input.address.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        let result = self.inner.update_metadata(request, cancel).await?;
        self.clear_latest(&address).await?;
        guard.disarm(None);
        Ok(result)
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        // A mutating endpoint like any other. It creates no byte object, which
        // is exactly why it needs invalidating: the address may have held a
        // file whose row and body are still cached, and after this call that
        // address is a directory. Leaving the row would let a stat outage serve
        // the old file's bytes for it.
        let address = request.input.address.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        let result = self.inner.create_directory(request, cancel).await?;
        self.clear_latest(&address).await?;
        guard.disarm(None);
        Ok(result)
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        let address = request.input.address.clone();
        let guard = MutationGuard::arm(&self.cache, &self.partition, &address).await;
        let subtree_guard =
            SubtreeClear::arm(&self.cache, &self.partition, &self.generations, &address);
        self.inner.delete_directory(request, cancel).await?;
        // Both scopes are invalidated even if the first fails; see `rename`.
        // Their guards cover inner errors and dropped futures as well.
        let cleared = self.clear_latest(&address).await;
        let subtree = subtree_guard.sweep(SubtreeSweep::Invalidate).await;
        cleared.and(subtree)?;
        subtree_guard.disarm();
        guard.disarm(None);
        Ok(())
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

        // A watched change proves the last-filled content superseded: clear the
        // availability index so the stat-error fallback cannot serve it.
        // Content entries need nothing on the strict path — the changed
        // validator makes them unreachable, and the metadata cache below drops
        // its stat entries on the same events so the next validator lookup is
        // fresh. Mirrors `MetadataCacheWrapper::watch_directory`:
        //
        // - A caller open sweeps availability at and under the watched prefix
        //   before returning the stream. A local cache failure leaves the
        //   backend subscription usable. The managed drain performs its own sweep.
        // - `Object` drops the address's index entry; a `Deleted` object
        //   additionally drops everything UNDER it (a deleted directory takes
        //   its children's fallback entries with it — for a file address the
        //   prefix sweep matches nothing extra).
        // - `Lapsed` means events were lost, so anything under the watched
        //   prefix may be stale: drop the whole watched subtree.
        // - A stream error is an out-of-band coverage gap, so
        //   `GapSweepStream`'s `on_gap` sweeps the subtree. An ordinary caller
        //   stream also sweeps on a clean end. The cache-owned managed drain
        //   reconnects finite clean batches with bounded backoff instead, so
        //   it does not wipe the cache on every batch.
        //
        // Each clear also bumps the mutation generation of any in-flight tee it
        // covers, so a concurrent tee cannot re-publish a just-cleared row.
        // Push watches await event clears and gap sweeps on the blocking pool
        // before delivering the frame or end. Pull watches run them inline.
        let stream = if caller_watch {
            let mut pending = PendingWatchStream {
                stream: Some(stream),
                runtime: tokio::runtime::Handle::current(),
            };
            let cache = Arc::clone(&self.cache);
            let partition = self.partition.clone();
            let generations = Arc::clone(&self.generations);
            let prefix = watched_prefix.clone();
            let cancel = teardown
                .as_ref()
                .map(CancellationToken::child_token)
                .unwrap_or_default();
            let _cancel_on_drop = cancel.clone().drop_guard();
            let sweep = tokio::task::spawn_blocking(move || {
                SubtreeSweep::WatchOpen(&cancel).clear(&cache, &partition, &generations, &prefix)
            })
            .await
            .map_err(|_| Error::new(ErrorCode::Internal, "byte cache watch-open sweep failed"))
            .flatten();
            if let Err(error) = sweep {
                if error.code() == ErrorCode::Cancelled {
                    return Err(error);
                }
                tracing::warn!(
                    prefix = %origin_only(&watched_prefix),
                    code = ?error.code(),
                    "byte cache could not clear availability on watch open"
                );
            }
            pending
                .stream
                .take()
                .expect("pending watch owns the stream")
        } else {
            stream
        };
        let cache = Arc::clone(&self.cache);
        let partition = self.partition.clone();
        let generations = Arc::clone(&self.generations);
        let event_prefix = watched_prefix.clone();
        let gap_cache = Arc::clone(&self.cache);
        let gap_partition = self.partition.clone();
        let gap_generations = Arc::clone(&self.generations);
        let gap_prefix = watched_prefix;
        Ok(GapSweepStream::new(
            stream,
            teardown,
            caller_watch,
            move |event: &ChangeEvent| match event {
                ChangeEvent::Opened => {}
                ChangeEvent::Object { address, kind, .. } => {
                    if let Err(error) =
                        clear_watched_object(&cache, &partition, &generations, address)
                    {
                        // The fence has already been raised, so an in-flight
                        // tee cannot republish; the row itself outliving this
                        // event is a lost invalidation worth a line.
                        tracing::debug!(
                            address = %trace_address(address),
                            error = %error,
                            "byte cache could not drop a watched object's availability row"
                        );
                    }
                    if *kind == ChangeKind::Deleted {
                        let _ = clear_subtree_impl(&cache, &partition, &generations, address);
                    }
                }
                ChangeEvent::Lapsed { .. } => {
                    let _ = clear_subtree_impl(&cache, &partition, &generations, &event_prefix);
                }
            },
            move || {
                let _ =
                    clear_subtree_impl(&gap_cache, &gap_partition, &gap_generations, &gap_prefix);
            },
        )
        .into_change_stream())
    }
}

#[cfg(test)]
mod ranged_delegate_fill_tests {
    use super::*;

    fn cache() -> (tempfile::TempDir, Arc<Cache>) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: dir.path().join("cache"),
            })
            .unwrap(),
        );
        (dir, cache)
    }

    #[tokio::test]
    async fn copied_delegate_size_mismatch_publishes_nothing() {
        let (dir, cache) = cache();
        let path = dir.path().join("delegate");
        for body in [b"abc".as_slice(), b"abcde".as_slice()] {
            std::fs::write(&path, body).unwrap();

            assert!(
                fill_ranged_delegate(
                    &cache,
                    "delegate-key",
                    &strong_record("v1"),
                    &path,
                    4,
                    None,
                    None
                )
                .await
                .unwrap()
                .is_none()
            );
            assert!(cache.lookup("delegate-key").unwrap().is_none());
            assert_eq!(cache.status().unwrap().staging_files, 0);
        }
    }

    #[tokio::test]
    async fn copied_delegate_is_complete_and_pinned() {
        let (dir, cache) = cache();
        let path = dir.path().join("delegate");
        std::fs::write(&path, b"abcd").unwrap();

        let put = fill_ranged_delegate(
            &cache,
            "delegate-key",
            &strong_record("v1"),
            &path,
            4,
            None,
            None,
        )
        .await
        .unwrap()
        .unwrap();

        assert_eq!(put.entry.size, 4);
        assert!(put.lease.is_some());
        cache.remove_index("delegate-key").unwrap();
        assert_eq!(std::fs::read(&put.entry.path).unwrap(), b"abcd");
        assert_eq!(cache.status().unwrap().staging_files, 0);
    }

    #[tokio::test]
    async fn cancelled_delegate_copy_publishes_nothing() {
        let (dir, cache) = cache();
        let path = dir.path().join("delegate");
        std::fs::write(&path, b"abcd").unwrap();
        let cancel = CancellationToken::new();
        cancel.cancel();

        let error = fill_ranged_delegate(
            &cache,
            "delegate-key",
            &strong_record("v1"),
            &path,
            4,
            Some(&cancel),
            None,
        )
        .await
        .err()
        .unwrap();

        assert_eq!(error.code(), ErrorCode::Cancelled);
        assert!(cache.lookup("delegate-key").unwrap().is_none());
        assert_eq!(cache.status().unwrap().staging_files, 0);
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures seed the cache directly"
)]
mod range_fill_tests {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

    use futures::StreamExt as _;

    use super::*;

    const BODY: &[u8] = b"0123456789";
    const ETAG: &str = "range-etag";

    #[derive(Clone)]
    enum StreamInterruption {
        Fail,
        WaitForCancellation(Arc<tokio::sync::Notify>),
    }

    struct RangeInner {
        reads: AtomicUsize,
        stats: AtomicUsize,
        stat_outage: AtomicBool,
        returned_bytes: AtomicUsize,
        read_options: Mutex<Vec<ReadOptions>>,
        current_etag: &'static str,
        stat_etag: Option<String>,
        stat_strength: EtagStrength,
        stat_size: u64,
        streaming: bool,
        stream_interruption: Option<StreamInterruption>,
        whole_read_gate: Option<Arc<tokio::sync::Notify>>,
        read_started: tokio::sync::Notify,
        read_etag: Option<&'static str>,
        read_strength: EtagStrength,
        read_size: Option<u64>,
        read_body: &'static [u8],
        last_options: Mutex<Option<ReadOptions>>,
        last_cancel: Mutex<Option<CancellationToken>>,
    }

    impl Default for RangeInner {
        fn default() -> Self {
            Self {
                reads: AtomicUsize::new(0),
                stats: AtomicUsize::new(0),
                stat_outage: AtomicBool::new(false),
                returned_bytes: AtomicUsize::new(0),
                read_options: Mutex::new(Vec::new()),
                current_etag: ETAG,
                stat_etag: Some(ETAG.into()),
                stat_strength: EtagStrength::Strong,
                stat_size: BODY.len() as u64,
                streaming: false,
                stream_interruption: None,
                whole_read_gate: None,
                read_started: tokio::sync::Notify::new(),
                read_etag: Some(ETAG),
                read_strength: EtagStrength::Strong,
                read_size: Some(BODY.len() as u64),
                read_body: BODY,
                last_options: Mutex::new(None),
                last_cancel: Mutex::new(None),
            }
        }
    }

    #[async_trait]
    impl Layer for RangeInner {
        fn name(&self) -> &str {
            "range-inner"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("range-inner", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            self.stats.fetch_add(1, Ordering::SeqCst);
            if self.stat_outage.load(Ordering::SeqCst) {
                return Err(Error::new(ErrorCode::Transient, "stat outage"));
            }
            let mut info = cached_object_info(
                request.input.address,
                self.stat_size,
                self.stat_etag.clone(),
            );
            info.etag_strength = self.stat_strength;
            Ok(info)
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            let options = request.input.options;
            *self.last_options.lock().unwrap() = Some(options.clone());
            self.read_options.lock().unwrap().push(options.clone());
            *self.last_cancel.lock().unwrap() = cancel.clone();
            if options
                .if_match
                .as_deref()
                .is_some_and(|etag| etag != self.current_etag)
            {
                return Err(Error::new(ErrorCode::PreconditionFailed, "etag mismatch"));
            }
            let bytes = match options.range.as_ref() {
                Some(range) => slice_window(self.read_body, range)?,
                None => self.read_body.to_vec(),
            };
            self.returned_bytes.fetch_add(bytes.len(), Ordering::SeqCst);
            let mut info = cached_object_info(
                request.input.address,
                self.stat_size,
                self.read_etag.map(str::to_owned),
            );
            info.size = self.read_size;
            info.etag_strength = self.read_strength;
            if options.range.is_none()
                && let Some(gate) = &self.whole_read_gate
            {
                self.read_started.notify_one();
                gate.notified().await;
            }
            if options.range.is_none()
                && let Some(interruption) = self.stream_interruption.clone()
            {
                let first =
                    futures::stream::once(async { Ok(bytes::Bytes::from_static(&BODY[..3])) });
                let tail = futures::stream::once(async move {
                    match interruption {
                        StreamInterruption::Fail => Err(Error::new(
                            ErrorCode::Transient,
                            "stream failed after first chunk",
                        )),
                        StreamInterruption::WaitForCancellation(waiting) => {
                            let cancel = cancel.expect("the caller's token is forwarded");
                            waiting.notify_one();
                            cancel.cancelled().await;
                            Err(Error::new(ErrorCode::Cancelled, "inner stream cancelled"))
                        }
                    }
                });
                return Ok(ReadResult::Stream {
                    stream: Box::pin(first.chain(tail)),
                    info,
                });
            }
            if self.streaming {
                let chunks: Vec<_> = bytes
                    .chunks(3)
                    .map(|chunk| Ok(bytes::Bytes::copy_from_slice(chunk)))
                    .collect();
                Ok(ReadResult::Stream {
                    stream: Box::pin(futures::stream::iter(chunks)),
                    info,
                })
            } else {
                Ok(ReadResult::Bytes { bytes, info })
            }
        }
    }

    fn config(fill: bool) -> LayerConfig {
        let mut config = LayerConfig::new();
        if fill {
            config.insert("range_miss".into(), ConfigValue::String("fill".into()));
            config.insert("max_object_bytes".into(), ConfigValue::Int(1024));
        }
        config
    }

    async fn build(
        fill: bool,
        inner: Arc<RangeInner>,
    ) -> (tempfile::TempDir, Arc<Cache>, LayerHandle) {
        build_with_config(config(fill), inner).await
    }

    async fn build_with_config(
        config: LayerConfig,
        inner: Arc<RangeInner>,
    ) -> (tempfile::TempDir, Arc<Cache>, LayerHandle) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: dir.path().join("cache"),
            })
            .unwrap(),
        );
        let layer = ByteCacheWrapperFactory::with_cache(cache.clone())
            .create_wrapper("range-cache", &config, inner, None)
            .await
            .unwrap();
        (dir, cache, layer)
    }

    fn request(range: Option<ByteRange>, to_bytes: bool) -> Request<ReadRequest> {
        let mut request = Request::new(ReadRequest {
            address: Url::parse("test:///range-object").unwrap(),
            options: ReadOptions {
                range,
                ..ReadOptions::default()
            },
        });
        if to_bytes {
            request
                .extensions
                .insert(READ_TO_BYTES_EXTENSION, Vec::new());
        }
        request
    }

    fn range(start: u64, end_inclusive: Option<u64>) -> Option<ByteRange> {
        Some(ByteRange {
            start,
            end_inclusive,
        })
    }

    fn live_content_leases(cache: &Cache) -> u64 {
        // Status counts cache-owner registrations, which live as long as the
        // cache. Object leases are counted per owner and in the CAS aggregate.
        let index = cache.status().unwrap().state_dir.join("index.sqlite");
        let conn = rusqlite::Connection::open_with_flags(
            index,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        let (owned, aggregate): (u64, u64) = conn
            .query_row(
                "SELECT (SELECT COALESCE(SUM(count), 0) FROM cas_leases), \
                        (SELECT COALESCE(SUM(lease_count), 0) FROM cache_entries)",
                [],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(owned, aggregate, "lease owner and CAS counts must agree");
        aggregate
    }

    async fn warm(layer: &LayerHandle) {
        let result = layer.read(request(None, true), None).await.unwrap();
        let ReadResult::Bytes { bytes, .. } = result else {
            panic!("whole buffered read must return bytes");
        };
        assert_eq!(bytes, BODY);
    }

    async fn collect(result: ReadResult) -> (Vec<u8>, ObjectInfo) {
        match result {
            ReadResult::Bytes { bytes, info } => (bytes, info),
            ReadResult::Stream { stream, info } => {
                (buffer_read_stream(stream, None).await.unwrap(), info)
            }
            ReadResult::LocalDelegate(local) => {
                (tokio::fs::read(&local.path).await.unwrap(), local.info)
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[tokio::test]
    async fn ranged_fill_sends_the_raw_strong_etag_not_the_cache_key() {
        const RAW: &str = "\0Wopaque";
        let inner = Arc::new(RangeInner {
            current_etag: RAW,
            stat_etag: Some(RAW.into()),
            read_etag: Some(RAW),
            ..Default::default()
        });
        let (_dir, _cache, layer) = build(true, inner.clone()).await;
        for _ in 0..2 {
            let result = layer
                .read(request(range(1, Some(3)), true), None)
                .await
                .unwrap();
            let ReadResult::Bytes { bytes, info } = result else {
                panic!("buffered range")
            };
            assert_eq!(bytes, b"123");
            assert_eq!(info.etag.as_deref(), Some(RAW));
            assert_eq!(info.etag_strength, EtagStrength::Strong);
        }
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        assert_eq!(
            inner.read_options.lock().unwrap()[0].if_match.as_deref(),
            Some(RAW)
        );
    }

    #[tokio::test]
    async fn default_ranged_miss_passes_through_as_a_ranged_read_and_leaves_no_entry() {
        for to_bytes in [false, true] {
            let inner = Arc::new(RangeInner::default());
            let (_dir, cache, layer) = build(false, inner.clone()).await;
            let request = request(range(2, Some(5)), to_bytes);
            let options = request.input.options.clone();

            let (bytes, info) = collect(layer.read(request, None).await.unwrap()).await;

            assert_eq!(bytes, b"2345");
            assert_eq!(info.size, Some(BODY.len() as u64));
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
            assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(cache.status().unwrap().entries, 0);
        }
    }

    #[tokio::test]
    async fn fill_passes_through_over_bound_and_untrusted_validator_objects() {
        for to_bytes in [false, true] {
            for (bound, stat_etag, stat_strength, if_match) in [
                (9, Some(ETAG), EtagStrength::Strong, None),
                (10, Some(ETAG), EtagStrength::Weak, None),
                (10, None, EtagStrength::Unspecified, None),
                (10, Some(ETAG), EtagStrength::Strong, Some("different-etag")),
            ] {
                let inner = Arc::new(RangeInner {
                    stat_etag: stat_etag.map(str::to_owned),
                    stat_strength,
                    ..RangeInner::default()
                });
                let mut config = config(true);
                config.insert(
                    "range_fill_max_object_bytes".into(),
                    ConfigValue::Int(bound),
                );
                let (_dir, cache, layer) = build_with_config(config, inner.clone()).await;
                let mut request = request(range(2, Some(5)), to_bytes);
                request.input.options.if_match = if_match.map(str::to_owned);
                let address = request.input.address.clone();
                let options = request.input.options.clone();

                let result = layer.read(request, None).await;
                if if_match.is_some() {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::PreconditionFailed);
                } else {
                    let (bytes, _) = collect(result.unwrap()).await;
                    assert_eq!(bytes, b"2345");
                }

                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
                assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
                assert!(
                    cache
                        .lookup(&content_cache_key("local", &address, ETAG))
                        .unwrap()
                        .is_none()
                );
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn stale_small_stat_pins_fill_and_passes_through_a_large_replacement() {
        static REPLACEMENT: [u8; 2 * 1024 * 1024] = [b'x'; 2 * 1024 * 1024];
        for to_bytes in [false, true] {
            for conditional in [false, true] {
                let inner = Arc::new(RangeInner {
                    current_etag: "replacement",
                    read_etag: Some("replacement"),
                    read_size: Some(REPLACEMENT.len() as u64),
                    read_body: &REPLACEMENT,
                    streaming: !to_bytes,
                    ..RangeInner::default()
                });
                // The stat reports ten bytes; the live object exceeds the
                // wrapper's 1 KiB fill bound and honors If-Match before sending.
                let (_dir, layer) = concurrent_wrapper(inner.clone());
                let mut request = request(range(2, Some(5)), to_bytes);
                request.input.options.max_bytes = Some(4);
                request.input.options.if_match = conditional.then(|| ETAG.into());
                let address = request.input.address.clone();
                let original_options = request.input.options.clone();
                let result = layer.read(request, None).await;
                let mut expected_options = vec![ReadOptions {
                    if_match: Some(ETAG.into()),
                    range: None,
                    max_bytes: None,
                }];
                if conditional {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::PreconditionFailed);
                    assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                    assert_eq!(inner.returned_bytes.load(Ordering::SeqCst), 0);
                } else {
                    let (bytes, info) = collect(result.unwrap()).await;
                    assert_eq!(bytes, b"xxxx");
                    assert_eq!(info.etag.as_deref(), Some("replacement"));
                    assert_eq!(info.size, Some(REPLACEMENT.len() as u64));
                    assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
                    assert_eq!(inner.returned_bytes.load(Ordering::SeqCst), 4);
                    expected_options.push(original_options);
                }
                assert_eq!(*inner.read_options.lock().unwrap(), expected_options);
                assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
                for etag in [ETAG, "replacement"] {
                    assert!(
                        layer
                            .cache
                            .lookup(&content_cache_key("local", &address, etag))
                            .unwrap()
                            .is_none()
                    );
                }
                assert!(
                    last_known_validator_impl(&layer.cache, "local", &address)
                        .await
                        .is_none()
                );
                assert_eq!(layer.cache.status().unwrap().staging_files, 0);
                assert!(layer.range_fills.lock().unwrap().is_empty());
            }
        }
    }

    #[tokio::test]
    async fn fill_that_fails_or_is_cancelled_part_way_publishes_nothing() {
        for to_bytes in [false, true] {
            for cancelled in [false, true] {
                let waiting = Arc::new(tokio::sync::Notify::new());
                let inner = Arc::new(RangeInner {
                    stream_interruption: Some(if cancelled {
                        StreamInterruption::WaitForCancellation(waiting.clone())
                    } else {
                        StreamInterruption::Fail
                    }),
                    ..RangeInner::default()
                });
                let (_dir, cache, layer) = build(true, inner.clone()).await;
                // The first chunk contains the entire window, but not the object.
                let request = request(range(0, Some(1)), to_bytes);
                let address = request.input.address.clone();
                let key = content_cache_key("local", &address, ETAG);
                let cancel = CancellationToken::new();
                let read = layer.read(request, Some(cancel.clone()));
                let result = if cancelled {
                    tokio::time::timeout(std::time::Duration::from_secs(5), async {
                        let (result, ()) = tokio::join!(read, async {
                            // Polling the second chunk proves the first was staged.
                            waiting.notified().await;
                            assert_eq!(cache.status().unwrap().staging_files, 1);
                            assert!(cache.lookup(&key).unwrap().is_none());
                            assert!(
                                last_known_validator_impl(&cache, "local", &address)
                                    .await
                                    .is_none()
                            );
                            cancel.cancel();
                        });
                        result
                    })
                    .await
                    .expect("ranged fill must stop when cancelled mid-stream")
                } else {
                    read.await
                };

                assert_eq!(
                    result.unwrap_err().code(),
                    if cancelled {
                        ErrorCode::Cancelled
                    } else {
                        ErrorCode::Transient
                    }
                );
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
                assert_eq!(
                    *inner.last_options.lock().unwrap(),
                    Some(ReadOptions {
                        if_match: Some(ETAG.into()),
                        ..ReadOptions::default()
                    })
                );
                assert!(cache.lookup(&key).unwrap().is_none());
                assert_eq!(cache.status().unwrap().staging_files, 0);
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
            }
        }
    }

    fn concurrent_wrapper(inner: Arc<RangeInner>) -> (tempfile::TempDir, Arc<ByteCacheWrapper>) {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: dir.path().join("cache"),
            })
            .unwrap(),
        );
        let wrapper = Arc::new(ByteCacheWrapper {
            name: "range-cache".into(),
            descriptor: ByteCacheWrapperFactory::default().descriptor(),
            watch_state: CacheWatchState::new(false),
            route_validators: Arc::new(RouteValidators::new()),
            in_place_roots: Mutex::default(),
            #[cfg(test)]
            fill_clock: None,
            route_discovery: Mutex::default(),
            fill_skip_warnings: Mutex::default(),
            inner,
            cache: AvailabilityCache::from_cache(cache),
            partition: "local".into(),
            lost_backing_fallback: false,
            max_object_bytes: Some(1024),
            range_fill: Some(1024),
            range_fills: Arc::new(Mutex::new(HashMap::new())),
            max_cache_bytes: None,
            warm_delegates: false,
            generations: Arc::new(Mutex::new(HashMap::new())),
        });
        (dir, wrapper)
    }

    async fn bounded<T>(future: impl std::future::Future<Output = T>) -> T {
        tokio::time::timeout(std::time::Duration::from_secs(5), future)
            .await
            .expect("ranged fill and its followers must finish")
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fill_concurrent_ranged_misses_share_one_inner_read() {
        for streaming in [false, true] {
            let release = Arc::new(tokio::sync::Notify::new());
            let inner = Arc::new(RangeInner {
                streaming,
                whole_read_gate: Some(release.clone()),
                ..RangeInner::default()
            });
            let (_dir, layer) = concurrent_wrapper(inner.clone());
            let leader = tokio::spawn({
                let layer = layer.clone();
                async move {
                    collect(
                        layer
                            .read(request(range(0, Some(2)), true), None)
                            .await
                            .unwrap(),
                    )
                    .await
                }
            });
            bounded(inner.read_started.notified()).await;
            let windows = [
                (2, Some(5), true),
                (6, None, false),
                (9, Some(99), true),
                (1, Some(1), false),
            ];
            let mut followers = futures::stream::FuturesUnordered::new();
            for (start, end, to_bytes) in windows {
                let layer = layer.clone();
                followers.push(async move {
                    let window = range(start, end);
                    let (bytes, info) = collect(
                        layer
                            .read(request(window.clone(), to_bytes), None)
                            .await
                            .unwrap(),
                    )
                    .await;
                    assert_eq!(bytes, slice_window(BODY, &window.unwrap()).unwrap());
                    assert_eq!(info.size, Some(BODY.len() as u64));
                    assert_eq!(info.etag.as_deref(), Some(ETAG));
                });
            }
            // The fixture's strong stat completes immediately. Polling each
            // follower to Pending enrolls it before releasing the whole read.
            assert!(futures::poll!(followers.next()).is_pending());
            assert_eq!(inner.stats.load(Ordering::SeqCst), windows.len() + 1);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
            assert_eq!(layer.range_fills.lock().unwrap().len(), 1);
            release.notify_one();
            bounded(async { while followers.next().await.is_some() {} }).await;
            let (bytes, _) = bounded(leader).await.unwrap();
            assert_eq!(bytes, b"012");
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
            assert!(layer.range_fills.lock().unwrap().is_empty());
            let address = request(None, true).input.address;
            assert_eq!(
                layer
                    .cache
                    .get_entry_async(&content_cache_key("local", &address, ETAG))
                    .await
                    .unwrap()
                    .unwrap()
                    .bytes,
                BODY
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follower_passes_through_when_the_leader_fetch_fails() {
        for to_bytes in [false, true] {
            let release = Arc::new(tokio::sync::Notify::new());
            let inner = Arc::new(RangeInner {
                whole_read_gate: Some(release.clone()),
                stream_interruption: Some(StreamInterruption::Fail),
                ..RangeInner::default()
            });
            let (_dir, layer) = concurrent_wrapper(inner.clone());
            let leader = tokio::spawn({
                let layer = layer.clone();
                async move { layer.read(request(range(0, Some(1)), to_bytes), None).await }
            });
            bounded(inner.read_started.notified()).await;
            let original = request(range(4, Some(7)), to_bytes);
            let options = original.input.options.clone();
            let address = original.input.address.clone();
            let mut follower = Box::pin(layer.read(original, None));
            assert!(futures::poll!(&mut follower).is_pending());
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
            release.notify_one();
            assert_eq!(
                bounded(leader).await.unwrap().unwrap_err().code(),
                ErrorCode::Transient
            );
            let (bytes, _) = collect(bounded(follower).await.unwrap()).await;
            assert_eq!(bytes, b"4567");
            assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert!(layer.range_fills.lock().unwrap().is_empty());
            assert!(
                layer
                    .cache
                    .lookup(&content_cache_key("local", &address, ETAG))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(layer.cache.status().unwrap().staging_files, 0);
            assert!(
                last_known_validator_impl(&layer.cache, "local", &address)
                    .await
                    .is_none()
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn follower_passes_through_when_the_leader_is_cancelled_or_dropped() {
        for abort in [false, true] {
            let waiting = Arc::new(tokio::sync::Notify::new());
            let inner = Arc::new(RangeInner {
                stream_interruption: Some(StreamInterruption::WaitForCancellation(waiting.clone())),
                ..RangeInner::default()
            });
            let (_dir, layer) = concurrent_wrapper(inner.clone());
            let cancel = CancellationToken::new();
            let leader = tokio::spawn({
                let layer = layer.clone();
                let cancel = cancel.clone();
                async move {
                    layer
                        .read(request(range(0, Some(1)), true), Some(cancel))
                        .await
                }
            });
            bounded(waiting.notified()).await;
            assert_eq!(layer.cache.status().unwrap().staging_files, 1);
            let mut follower = Box::pin(layer.read(request(range(6, None), false), None));
            assert!(futures::poll!(&mut follower).is_pending());
            if abort {
                leader.abort();
                assert!(bounded(leader).await.unwrap_err().is_cancelled());
            } else {
                cancel.cancel();
                assert_eq!(
                    bounded(leader).await.unwrap().unwrap_err().code(),
                    ErrorCode::Cancelled
                );
            }
            let (bytes, _) = collect(bounded(follower).await.unwrap()).await;
            assert_eq!(bytes, b"6789");
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert!(layer.range_fills.lock().unwrap().is_empty());
            let address = request(None, true).input.address;
            assert!(
                layer
                    .cache
                    .lookup(&content_cache_key("local", &address, ETAG))
                    .unwrap()
                    .is_none()
            );
            assert_eq!(layer.cache.status().unwrap().staging_files, 0);
            assert!(
                last_known_validator_impl(&layer.cache, "local", &address)
                    .await
                    .is_none()
            );
        }
    }

    #[test]
    fn queued_fill_commit_is_discarded_when_the_read_is_cancelled_or_dropped() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        runtime.block_on(async {
            // A streamed inner result stages before admission and commits in
            // the job; a buffered one runs its whole `put` in the job.
            for (streaming, drop_read) in
                [(true, false), (true, true), (false, false), (false, true)]
            {
                let release_read = Arc::new(tokio::sync::Notify::new());
                let inner = Arc::new(RangeInner {
                    streaming,
                    whole_read_gate: Some(release_read.clone()),
                    ..RangeInner::default()
                });
                let (_dir, layer) = concurrent_wrapper(inner.clone());
                let cancel = CancellationToken::new();
                let mut leader = Box::pin(layer.read(
                    request(range(0, Some(1)), true),
                    (!drop_read).then(|| cancel.clone()),
                ));
                bounded(async {
                    tokio::select! {
                        _ = inner.read_started.notified() => {}
                        _ = &mut leader => panic!("the whole read must wait for release"),
                    }
                })
                .await;

                // The availability snapshot is complete. Occupy the only
                // blocking worker before allowing the stream to reach commit.
                let (release_worker, wait) = std::sync::mpsc::channel::<()>();
                let (started, running) = tokio::sync::oneshot::channel();
                let occupier = tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    let _ = wait.recv();
                });
                bounded(running).await.unwrap();
                release_read.notify_one();
                assert!(futures::poll!(&mut leader).is_pending());
                assert_eq!(
                    layer.cache.status().unwrap().staging_files,
                    u64::from(streaming)
                );

                let original = request(range(4, Some(7)), false);
                let options = original.input.options.clone();
                let address = original.input.address.clone();
                let key = content_cache_key("local", &address, ETAG);
                let mut follower = Box::pin(layer.read(original, None));
                assert!(futures::poll!(&mut follower).is_pending());
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert!(layer.cache.lookup(&key).unwrap().is_none());

                let leader = if drop_read {
                    // No caller token: dropping the future must also revoke
                    // permission for its queued task to publish.
                    drop(leader);
                    None
                } else {
                    cancel.cancel();
                    Some(leader)
                };
                assert_eq!(layer.range_fills.lock().unwrap().len(), 1);
                assert!(futures::poll!(&mut follower).is_pending());
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);

                release_worker.send(()).unwrap();
                bounded(occupier).await.unwrap();
                if let Some(leader) = leader {
                    assert_eq!(
                        bounded(leader).await.unwrap_err().code(),
                        ErrorCode::Cancelled
                    );
                }
                let (bytes, info) = collect(bounded(follower).await.unwrap()).await;
                assert_eq!(bytes, b"4567");
                assert_eq!(info.size, Some(BODY.len() as u64));
                assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
                assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
                assert!(layer.cache.lookup(&key).unwrap().is_none());
                assert_eq!(layer.cache.status().unwrap().staging_files, 0);
                assert!(layer.range_fills.lock().unwrap().is_empty());
                assert!(
                    last_known_validator_impl(&layer.cache, "local", &address)
                        .await
                        .is_none()
                );
            }
        });
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn cancelling_a_follower_leaves_the_leader_running() {
        let release = Arc::new(tokio::sync::Notify::new());
        let inner = Arc::new(RangeInner {
            whole_read_gate: Some(release.clone()),
            ..RangeInner::default()
        });
        let (_dir, layer) = concurrent_wrapper(inner.clone());
        let leader = tokio::spawn({
            let layer = layer.clone();
            async move { layer.read(request(range(0, Some(1)), true), None).await }
        });
        bounded(inner.read_started.notified()).await;
        let cancel = CancellationToken::new();
        let mut follower =
            Box::pin(layer.read(request(range(6, None), true), Some(cancel.clone())));
        assert!(futures::poll!(&mut follower).is_pending());
        cancel.cancel();
        assert_eq!(
            bounded(follower).await.unwrap_err().code(),
            ErrorCode::Cancelled
        );
        assert_eq!(layer.range_fills.lock().unwrap().len(), 1);
        release.notify_one();
        let (bytes, _) = collect(bounded(leader).await.unwrap().unwrap()).await;
        assert_eq!(bytes, b"01");
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        assert!(layer.range_fills.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn fill_ranged_miss_reads_the_whole_object_once_and_serves_later_reads_from_cache() {
        for streaming in [false, true] {
            for to_bytes in [false, true] {
                let inner = Arc::new(RangeInner {
                    streaming,
                    ..RangeInner::default()
                });
                let (_dir, cache, layer) = build(true, inner.clone()).await;
                let mut first = request(range(2, Some(5)), to_bytes);
                // A whole-object fetch must not inherit the window's buffer cap.
                first.input.options.max_bytes = Some(4);
                first.input.options.if_match = Some(ETAG.into());
                let address = first.input.address.clone();
                let (bytes, info) = collect(layer.read(first, None).await.unwrap()).await;
                assert_eq!(bytes, b"2345");
                assert_eq!(info.size, Some(BODY.len() as u64));
                assert_eq!(info.etag.as_deref(), Some(ETAG));
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert_eq!(
                    *inner.last_options.lock().unwrap(),
                    Some(ReadOptions {
                        if_match: Some(ETAG.into()),
                        range: None,
                        max_bytes: None,
                    })
                );
                let content = cache
                    .get_entry_async(&content_cache_key("local", &address, ETAG))
                    .await
                    .unwrap()
                    .expect("complete content is committed before read returns");
                assert_eq!(content.bytes, BODY);
                assert_eq!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .as_deref(),
                    Some(ETAG)
                );

                for to_bytes in [false, true] {
                    let (bytes, info) = collect(
                        layer
                            .read(request(range(7, None), to_bytes), None)
                            .await
                            .unwrap(),
                    )
                    .await;
                    assert_eq!(bytes, b"789");
                    assert_eq!(info.size, Some(BODY.len() as u64));
                    let (bytes, _) =
                        collect(layer.read(request(None, to_bytes), None).await.unwrap()).await;
                    assert_eq!(bytes, BODY);
                    assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                }
            }
        }
    }

    #[tokio::test]
    async fn fill_uses_stat_size_when_the_read_omits_it_for_the_same_validator() {
        for streaming in [false, true] {
            for to_bytes in [false, true] {
                let inner = Arc::new(RangeInner {
                    streaming,
                    read_size: None,
                    ..RangeInner::default()
                });
                let (_dir, cache, layer) = build(true, inner.clone()).await;
                let first = request(range(2, Some(5)), to_bytes);
                let address = first.input.address.clone();
                let (bytes, info) = collect(layer.read(first, None).await.unwrap()).await;
                assert_eq!(bytes, b"2345");
                assert_eq!(info.size, Some(BODY.len() as u64));
                assert_eq!(
                    cache
                        .get_entry_async(&content_cache_key("local", &address, ETAG))
                        .await
                        .unwrap()
                        .unwrap()
                        .bytes,
                    BODY
                );
                let (bytes, info) = collect(
                    layer
                        .read(request(range(8, None), to_bytes), None)
                        .await
                        .unwrap(),
                )
                .await;
                assert_eq!(bytes, b"89");
                assert_eq!(info.size, Some(BODY.len() as u64));
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
            }
        }
    }

    #[tokio::test]
    async fn fill_with_stat_size_rejects_incomplete_and_overlong_bodies() {
        for streaming in [false, true] {
            for body in [b"012".as_slice(), b"01234567890".as_slice()] {
                let inner = Arc::new(RangeInner {
                    streaming,
                    read_size: None,
                    read_body: body,
                    ..RangeInner::default()
                });
                let (_dir, cache, layer) = build(true, inner.clone()).await;
                let request = request(range(0, Some(1)), true);
                let address = request.input.address.clone();
                assert_eq!(
                    layer.read(request, None).await.unwrap_err().code(),
                    ErrorCode::Internal
                );
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert!(
                    cache
                        .lookup(&content_cache_key("local", &address, ETAG))
                        .unwrap()
                        .is_none()
                );
                assert_eq!(cache.status().unwrap().staging_files, 0);
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn fill_does_not_reuse_stat_size_for_a_changed_read_validator() {
        let inner = Arc::new(RangeInner {
            streaming: true,
            read_size: None,
            read_etag: Some("changed"),
            ..RangeInner::default()
        });
        let (_dir, cache, layer) = build(true, inner.clone()).await;
        let original = request(range(2, Some(5)), false);
        let address = original.input.address.clone();
        let options = original.input.options.clone();
        let cancel = CancellationToken::new();
        let result = layer.read(original, Some(cancel.clone())).await.unwrap();
        let forwarded = inner.last_cancel.lock().unwrap().clone().unwrap();
        assert!(
            !forwarded.is_cancelled(),
            "returning the stream must keep it usable"
        );
        let (bytes, _) = collect(result).await;
        cancel.cancel();
        assert!(
            forwarded.is_cancelled(),
            "the stream still follows caller cancellation"
        );
        assert_eq!(bytes, b"2345");
        assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
        assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
        for etag in [ETAG, "changed"] {
            assert!(
                cache
                    .lookup(&content_cache_key("local", &address, etag))
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            last_known_validator_impl(&cache, "local", &address)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn unpublishable_buffered_fills_serve_the_window_without_a_second_read() {
        for (read_etag, read_strength, read_size) in [
            (None, EtagStrength::Unspecified, None),
            (Some(ETAG), EtagStrength::Weak, Some(10)),
            (Some("changed"), EtagStrength::Strong, None),
            (Some(ETAG), EtagStrength::Strong, Some(2048)),
        ] {
            for (to_bytes, cap) in [(false, 4), (true, 4), (true, 3)] {
                let inner = Arc::new(RangeInner {
                    read_etag,
                    read_strength,
                    read_size,
                    ..RangeInner::default()
                });
                let (_dir, cache, layer) = build(true, inner.clone()).await;
                let mut request = request(range(2, Some(5)), to_bytes);
                request.input.options.max_bytes = Some(cap);
                let address = request.input.address.clone();
                let result = layer.read(request, None).await;
                if cap == 3 {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::ReadCapExceeded);
                } else {
                    let (bytes, _) = collect(result.unwrap()).await;
                    assert_eq!(bytes, b"2345");
                }
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                for etag in [ETAG, "changed"] {
                    assert!(
                        cache
                            .lookup(&content_cache_key("local", &address, etag))
                            .unwrap()
                            .is_none()
                    );
                }
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn abandoned_fill_stops_after_capturing_the_window() {
        for to_bytes in [false, true] {
            for options in [
                CacheOptions {
                    max_streaming_fills: Some(0),
                    ..CacheOptions::default()
                },
                CacheOptions {
                    max_streaming_staging_bytes: Some(0),
                    ..CacheOptions::default()
                },
            ] {
                let dir = tempfile::tempdir().unwrap();
                let cache = Arc::new(
                    Cache::open_with_options(
                        CacheConfig {
                            cache_root: dir.path().join("cache"),
                        },
                        options,
                    )
                    .unwrap(),
                );
                let inner = Arc::new(RangeInner {
                    stream_interruption: Some(StreamInterruption::Fail),
                    ..RangeInner::default()
                });
                let layer = ByteCacheWrapperFactory::with_cache(cache.clone())
                    .create_wrapper("range-cache", &config(true), inner.clone(), None)
                    .await
                    .unwrap();
                // The tail errors if polled; the first chunk contains the window.
                let request = request(range(0, Some(1)), to_bytes);
                let address = request.input.address.clone();
                let (bytes, _) = collect(layer.read(request, None).await.unwrap()).await;
                assert_eq!(bytes, b"01");
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert!(
                    cache
                        .lookup(&content_cache_key("local", &address, ETAG))
                        .unwrap()
                        .is_none()
                );
                assert_eq!(cache.status().unwrap().staging_files, 0);
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
            }
        }
    }

    #[tokio::test]
    async fn abandoned_fill_rejects_a_short_window() {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open_with_options(
                CacheConfig {
                    cache_root: dir.path().join("cache"),
                },
                CacheOptions {
                    max_streaming_fills: Some(0),
                    ..CacheOptions::default()
                },
            )
            .unwrap(),
        );
        let inner = Arc::new(RangeInner {
            streaming: true,
            read_body: b"012",
            ..RangeInner::default()
        });
        let layer = ByteCacheWrapperFactory::with_cache(cache.clone())
            .create_wrapper("range-cache", &config(true), inner.clone(), None)
            .await
            .unwrap();
        let request = request(range(2, Some(5)), true);
        let address = request.input.address.clone();
        assert_eq!(
            layer.read(request, None).await.unwrap_err().code(),
            ErrorCode::Internal
        );
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        assert!(
            cache
                .lookup(&content_cache_key("local", &address, ETAG))
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn buffered_hit_reads_a_tiny_window_from_an_object_above_the_fill_bound() {
        let size = 1024 * 1024;
        let inner = Arc::new(RangeInner {
            stat_size: size,
            ..RangeInner::default()
        });
        let mut config = config(true);
        config.remove("max_object_bytes");
        config.insert("range_fill_max_object_bytes".into(), ConfigValue::Int(1024));
        let (_dir, cache, layer) = build_with_config(config, inner.clone()).await;
        let mut request = request(range(size - 1, None), true);
        request.input.options.max_bytes = Some(1);
        let mut body = vec![0; size as usize];
        body[size as usize - 1] = b'x';
        cache
            .put_validated(
                &content_cache_key("local", &request.input.address, ETAG),
                &body,
                Some(&strong_record(ETAG)),
            )
            .unwrap();
        drop(body);
        let (bytes, info) = collect(layer.read(request, None).await.unwrap()).await;
        assert_eq!(bytes, b"x");
        assert_eq!(info.size, Some(size));
        assert_eq!(inner.reads.load(Ordering::SeqCst), 0);
        assert_eq!(live_content_leases(&cache), 0);
    }

    #[tokio::test]
    async fn fill_ranged_miss_rechecks_the_returned_etag_for_a_precondition() {
        let inner = Arc::new(RangeInner {
            read_etag: Some("changed"),
            ..RangeInner::default()
        });
        let (_dir, cache, layer) = build(true, inner.clone()).await;
        let mut request = request(range(2, Some(5)), true);
        request.input.options.if_match = Some(ETAG.into());
        let address = request.input.address.clone();
        let error = layer.read(request, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        assert_eq!(
            error.context(),
            Some(&ErrorContext::Identity {
                new_etag: Some("changed".into())
            })
        );
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        for etag in [ETAG, "changed"] {
            assert!(
                cache
                    .lookup(&content_cache_key("local", &address, etag))
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            last_known_validator_impl(&cache, "local", &address)
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn default_ranged_hits_reuse_a_complete_cached_object() {
        let inner = Arc::new(RangeInner::default());
        let (_dir, _cache, layer) = build(false, inner.clone()).await;
        warm(&layer).await;
        for to_bytes in [false, true] {
            let (bytes, info) = collect(
                layer
                    .read(request(range(2, Some(5)), to_bytes), None)
                    .await
                    .unwrap(),
            )
            .await;
            assert_eq!(bytes, b"2345");
            assert_eq!(info.size, Some(BODY.len() as u64));
        }
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn default_pinned_ranged_hits_reuse_a_complete_object_proved_by_the_stat() {
        let inner = Arc::new(RangeInner::default());
        let (_dir, cache, layer) = build(false, inner.clone()).await;
        warm(&layer).await;
        for to_bytes in [false, true] {
            let mut request = request(range(2, Some(5)), to_bytes);
            request.input.options.if_match = Some(ETAG.into());
            request.input.options.max_bytes = Some(4);
            let (bytes, info) = collect(layer.read(request, None).await.unwrap()).await;
            assert_eq!(bytes, b"2345");
            assert_eq!(info.size, Some(BODY.len() as u64));
            assert_eq!(info.etag.as_deref(), Some(ETAG));
            assert_eq!(info.etag_strength, EtagStrength::Strong);
            assert_eq!(live_content_leases(&cache), 0);
        }
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn default_pinned_ranges_without_a_proved_cached_object_pass_through_without_filling() {
        // (stat etag, stat strength, cached etag, pin): a pin the stat
        // disproves, a stale entry under the pin while the stat names a
        // replacement, a current pin with only the stale entry cached, a weak
        // stat, and no cached object at all.
        for (stat_etag, stat_strength, cached, pin) in [
            (ETAG, EtagStrength::Strong, Some(ETAG), "different-etag"),
            ("v2", EtagStrength::Strong, Some(ETAG), ETAG),
            ("v2", EtagStrength::Strong, Some(ETAG), "v2"),
            (ETAG, EtagStrength::Weak, Some(ETAG), ETAG),
            (ETAG, EtagStrength::Strong, None, ETAG),
        ] {
            for to_bytes in [false, true] {
                let inner = Arc::new(RangeInner {
                    current_etag: stat_etag,
                    stat_etag: Some(stat_etag.into()),
                    stat_strength,
                    read_etag: Some(stat_etag),
                    ..RangeInner::default()
                });
                let (_dir, cache, layer) = build(false, inner.clone()).await;
                let mut request = request(range(2, Some(5)), to_bytes);
                request.input.options.if_match = Some(pin.into());
                let address = request.input.address.clone();
                let options = request.input.options.clone();
                if let Some(etag) = cached {
                    cache
                        .put(&content_cache_key("local", &address, etag), BODY)
                        .unwrap();
                }
                let entries = cache.status().unwrap().entries;

                let result = layer.read(request, None).await;
                if pin == stat_etag {
                    let (bytes, info) = collect(result.unwrap()).await;
                    assert_eq!(bytes, b"2345");
                    assert_eq!(info.etag.as_deref(), Some(stat_etag));
                    assert_eq!(inner.returned_bytes.load(Ordering::SeqCst), 4);
                } else {
                    assert_eq!(result.unwrap_err().code(), ErrorCode::PreconditionFailed);
                }

                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
                assert_eq!(*inner.read_options.lock().unwrap(), vec![options]);
                assert_eq!(cache.status().unwrap().entries, entries);
                if cached != Some(stat_etag) {
                    assert!(
                        cache
                            .lookup(&content_cache_key("local", &address, stat_etag))
                            .unwrap()
                            .is_none()
                    );
                }
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
                assert_eq!(live_content_leases(&cache), 0);
            }
        }
    }

    #[tokio::test]
    async fn fill_ranged_hit_is_served_from_the_cached_whole_object_without_an_inner_read() {
        let inner = Arc::new(RangeInner::default());
        let (_dir, cache, layer) = build(true, inner.clone()).await;
        warm(&layer).await;
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        for to_bytes in [true, false] {
            for (start, end, expected) in [
                (2, Some(5), b"2345".as_slice()),
                (8, None, b"89".as_slice()),
                (8, Some(u64::MAX), b"89".as_slice()),
                (0, Some(0), b"0".as_slice()),
                (9, Some(9), b"9".as_slice()),
            ] {
                let mut request = request(range(start, end), to_bytes);
                request.input.options.max_bytes = Some(expected.len() as u64);
                if to_bytes {
                    request.input.options.if_match = Some(ETAG.into());
                }
                let result = layer.read(request, None).await.unwrap();
                let (bytes, info) = match result {
                    ReadResult::Bytes { bytes, info } if to_bytes => (bytes, info),
                    ReadResult::Stream { stream, info } if !to_bytes => {
                        assert_eq!(live_content_leases(&cache), 1);
                        (buffer_read_stream(stream, None).await.unwrap(), info)
                    }
                    other => panic!("unexpected ranged result: {other:?}"),
                };
                assert_eq!(bytes, expected);
                assert_eq!(info.size, Some(BODY.len() as u64));
                assert_eq!(info.etag.as_deref(), Some(ETAG));
                assert_eq!(info.etag_strength, EtagStrength::Strong);
                assert_eq!(live_content_leases(&cache), 0);
            }
        }
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stats.load(Ordering::SeqCst), 11);
    }

    #[tokio::test]
    async fn ranged_hits_require_a_current_stat_observation() {
        for fill in [false, true] {
            for to_bytes in [false, true] {
                for if_match in [None, Some(ETAG)] {
                    let inner = Arc::new(RangeInner::default());
                    let (_dir, cache, layer) = build(fill, inner.clone()).await;
                    warm(&layer).await;

                    let mut request = request(range(2, Some(5)), to_bytes);
                    request.input.options.if_match = if_match.map(str::to_owned);
                    request.input.options.max_bytes = Some(4);
                    let address = request.input.address.clone();
                    let options = request.input.options.clone();
                    assert!(
                        cache
                            .lookup(&content_cache_key("local", &address, ETAG))
                            .unwrap()
                            .is_some()
                    );
                    assert_eq!(
                        last_known_validator_impl(&cache, "local", &address)
                            .await
                            .as_deref(),
                        Some(ETAG)
                    );

                    inner.stat_outage.store(true, Ordering::SeqCst);
                    let (bytes, info) = collect(layer.read(request, None).await.unwrap()).await;

                    assert_eq!(bytes, b"2345");
                    assert_eq!(info.size, Some(BODY.len() as u64));
                    assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
                    assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
                    assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
                    assert_eq!(live_content_leases(&cache), 0);
                }
            }
        }
    }

    #[tokio::test]
    async fn default_pinned_range_during_a_stat_outage_reaches_the_replaced_origin() {
        for to_bytes in [false, true] {
            // The warm read caches ETAG; the origin has since moved to "v2".
            let inner = Arc::new(RangeInner {
                current_etag: "v2",
                ..RangeInner::default()
            });
            let (_dir, cache, layer) = build(false, inner.clone()).await;
            warm(&layer).await;
            inner.stat_outage.store(true, Ordering::SeqCst);

            let mut request = request(range(2, Some(5)), to_bytes);
            request.input.options.if_match = Some(ETAG.into());
            let options = request.input.options.clone();
            let error = layer.read(request, None).await.unwrap_err();

            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
            assert_eq!(live_content_leases(&cache), 0);
        }
    }

    #[tokio::test]
    async fn fill_ranged_stream_owns_lease_until_drop() {
        let inner = Arc::new(RangeInner::default());
        let (_dir, cache, layer) = build(true, inner.clone()).await;
        warm(&layer).await;
        let result = layer
            .read(request(range(2, Some(5)), false), None)
            .await
            .unwrap();
        let ReadResult::Stream { mut stream, .. } = result else {
            panic!("expected a ranged stream");
        };
        drop(layer);
        assert_eq!(live_content_leases(&cache), 1);
        assert_eq!(stream.next().await.unwrap().unwrap().as_ref(), b"2345");
        assert!(stream.next().await.is_none());
        assert_eq!(live_content_leases(&cache), 1);
        drop(stream);
        assert_eq!(live_content_leases(&cache), 0);
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fill_ranged_buffer_cap_applies_to_window() {
        let inner = Arc::new(RangeInner::default());
        let (_dir, cache, layer) = build(true, inner.clone()).await;
        warm(&layer).await;
        let mut request = request(range(2, Some(5)), true);
        request.input.options.max_bytes = Some(3);
        let error = layer.read(request, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
        assert_eq!(live_content_leases(&cache), 0);
        assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn fill_ranged_invalid_ranges_and_mismatched_preconditions_pass_through() {
        let inner = Arc::new(RangeInner::default());
        let (_dir, _cache, layer) = build(true, inner.clone()).await;
        warm(&layer).await;
        for range in [range(10, None), range(4, Some(3))] {
            let request = request(range, true);
            let options = request.input.options.clone();
            let error = layer.read(request, None).await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::InvalidArgument);
            assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
        }
        let mut request = request(range(2, Some(5)), false);
        request.input.options.if_match = Some("different-etag".into());
        let options = request.input.options.clone();
        let error = layer.read(request, None).await.unwrap_err();
        assert_eq!(error.code(), ErrorCode::PreconditionFailed);
        assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
        assert_eq!(inner.reads.load(Ordering::SeqCst), 4);
    }

    #[tokio::test]
    async fn fill_ranged_unvalidated_misses_pass_through_without_publishing() {
        for (stat_etag, stat_strength) in [
            (None, EtagStrength::Unspecified),
            (Some(ETAG.into()), EtagStrength::Weak),
            (Some(String::new()), EtagStrength::Strong),
        ] {
            let inner = Arc::new(RangeInner {
                stat_etag,
                stat_strength,
                ..RangeInner::default()
            });
            let (_dir, cache, layer) = build(true, inner.clone()).await;
            for to_bytes in [true, false] {
                let request = request(range(2, Some(5)), to_bytes);
                let address = request.input.address.clone();
                let options = request.input.options.clone();
                let result = layer.read(request, None).await.unwrap();
                let ReadResult::Bytes { bytes, .. } = result else {
                    panic!("miss must preserve the inner result");
                };
                assert_eq!(bytes, b"2345");
                assert_eq!(*inner.last_options.lock().unwrap(), Some(options));
                assert!(
                    cache
                        .lookup(&content_cache_key("local", &address, ETAG))
                        .unwrap()
                        .is_none()
                );
                assert!(
                    last_known_validator_impl(&cache, "local", &address)
                        .await
                        .is_none()
                );
            }
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        }
    }

    #[tokio::test]
    async fn default_ranged_misses_probe_and_oauth_bypasses_lookup() {
        for oauth in [false, true] {
            let inner = Arc::new(RangeInner::default());
            let (_dir, cache, layer) = build(oauth, inner.clone()).await;
            for to_bytes in [true, false] {
                let mut request = request(range(2, Some(5)), to_bytes);
                if oauth {
                    request
                        .extensions
                        .insert(ext::RESOLVED_OAUTH_CREDENTIAL, b"credential".to_vec());
                }
                let result = layer.read(request, None).await.unwrap();
                let ReadResult::Bytes { bytes, .. } = result else {
                    panic!("bypass must preserve the inner result");
                };
                assert_eq!(bytes, b"2345");
            }
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert_eq!(
                inner.stats.load(Ordering::SeqCst),
                if oauth { 0 } else { 2 }
            );
            assert_eq!(cache.status().unwrap().entries, 0);
        }
    }

    #[test]
    fn fill_ranged_window_rejects_empty_objects() {
        let error = cached_range_window(
            0,
            &ByteRange {
                start: 0,
                end_inclusive: None,
            },
        )
        .unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
    }
}

#[cfg(test)]
async fn build_with_warnings(
    root: &std::path::Path,
    build: impl std::future::Future<Output = Result<LayerHandle>>,
) -> (LayerHandle, Vec<ovstorage_test_log::CapturedEvent>) {
    use tracing::Instrument;
    // The build span follows the open to the blocking pool.
    let root = root.display().to_string();
    let logs = ovstorage_test_log::ProcessLogs::start();
    let layer = build
        .instrument(tracing::info_span!("cache_build", test_root = %root))
        .await
        .unwrap();
    let warnings = logs
        .events_at(tracing::Level::WARN)
        .into_iter()
        .filter(|event| {
            event
                .span_fields()
                .iter()
                .any(|(key, value)| *key == "test_root" && value == &root)
        })
        .collect();
    (layer, warnings)
}

#[cfg(test)]
mod pass_through_tests {
    use ovstorage_test_log::ThreadLogs;

    use super::*;

    #[derive(Default)]
    struct Inner {
        capture: bool,
        root_queries: std::sync::atomic::AtomicUsize,
    }

    #[async_trait]
    impl Layer for Inner {
        fn name(&self) -> &str {
            "inner"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("inner", LayerType::Backend, false)
        }

        fn supports_buffered_write_capture(&self) -> bool {
            self.capture
        }

        async fn stat(
            &self,
            _request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            panic!("pass-through reads must not validate through stat")
        }

        async fn list_address_roots(
            &self,
            _extensions: &Extensions,
            _cancel: Option<CancellationToken>,
        ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
            self.root_queries
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Err(Error::new(ErrorCode::Unsupported, "inner roots"))
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            assert_eq!(request, read_request());
            cancel.expect("the caller's token is forwarded").cancel();
            Err(Error::new(ErrorCode::PermissionDenied, "inner read"))
        }

        async fn materialize(
            &self,
            request: Request<ReadRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<LocalDelegate> {
            assert_eq!(request, read_request());
            cancel.expect("the caller's token is forwarded").cancel();
            Err(Error::new(ErrorCode::NotFound, "inner materialize"))
        }

        async fn write(
            &self,
            request: Request<WriteRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<WriteResult> {
            assert_eq!(request.input.address, read_request().input.address);
            assert_eq!(request.extensions, read_request().extensions);
            assert!(matches!(request.input.body, Body::Bytes(bytes) if bytes == b"payload"));
            cancel.expect("the caller's token is forwarded").cancel();
            Err(Error::new(ErrorCode::Conflict, "inner write"))
        }
    }

    fn read_request() -> Request<ReadRequest> {
        let mut request = Request::new(ReadRequest {
            address: Url::parse("test:///object").unwrap(),
            options: ReadOptions::default(),
        });
        request.extensions.insert("test", b"unchanged".to_vec());
        request
    }

    fn config(root: &std::path::Path, policy: Option<&str>) -> LayerConfig {
        let mut config = LayerConfig::new();
        config.insert(
            "cache_root".into(),
            ConfigValue::String(root.to_string_lossy().into_owned()),
        );
        if let Some(policy) = policy {
            config.insert(WHEN_UNUSABLE_KEY.into(), ConfigValue::String(policy.into()));
        }
        config
    }

    async fn build(factory: &ByteCacheWrapperFactory, config: &LayerConfig) -> Result<LayerHandle> {
        factory
            .create_wrapper(
                "optional-cache",
                config,
                Arc::new(Inner {
                    capture: true,
                    ..Inner::default()
                }),
                None,
            )
            .await
    }

    fn build_error(result: Result<LayerHandle>) -> Error {
        match result {
            Ok(_) => panic!("expected the layer build to fail"),
            Err(error) => error,
        }
    }

    #[test]
    fn policy_parser_and_descriptor_agree() {
        assert_eq!(
            when_unusable(&LayerConfig::new()).unwrap(),
            WhenUnusable::Fail
        );
        for policy in [WhenUnusable::Fail, WhenUnusable::PassThrough] {
            let config = config(std::path::Path::new("unused"), Some(policy.as_str()));
            assert_eq!(when_unusable(&config).unwrap(), policy);
        }
        let descriptor = ByteCacheWrapperFactory::default().descriptor();
        let field = descriptor
            .config_schema
            .iter()
            .find(|f| f.key == WHEN_UNUSABLE_KEY)
            .unwrap();
        assert!(matches!(
            &field.kind,
            ConfigFieldKind::Enum { source: EnumSource::Static(values) }
                if values == &WhenUnusable::ACCEPTED
        ));
        let error =
            when_unusable(&config(std::path::Path::new("unused"), Some("invalid"))).unwrap_err();
        for value in WhenUnusable::ACCEPTED {
            assert!(error.message().contains(value));
        }
    }

    #[tokio::test]
    async fn malformed_options_fail_before_open_in_both_modes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let factory = ByteCacheWrapperFactory::default();
        let logs = ThreadLogs::start();
        for policy in [None, Some("fail"), Some("pass_through")] {
            for (key, value) in [
                ("state_root", ConfigValue::String("old-state".into())),
                ("max_byte", ConfigValue::Int(123)),
                ("alow_network_filesystem", ConfigValue::Bool(true)),
                ("cache_root", ConfigValue::Int(42)),
                ("max_bytes", ConfigValue::Int(-1)),
                ("max_streaming_fills", ConfigValue::Bool(true)),
                (
                    ALLOW_NETWORK_FILESYSTEM_KEY,
                    ConfigValue::String("yes".into()),
                ),
                (WHEN_UNUSABLE_KEY, ConfigValue::Bool(true)),
                (
                    WHEN_UNUSABLE_KEY,
                    ConfigValue::String("PASS_THROUGH".into()),
                ),
                ("partition", ConfigValue::Bool(true)),
                ("lost_backing_fallback", ConfigValue::String("yes".into())),
                ("max_object_bytes", ConfigValue::Int(-1)),
                ("range_miss", ConfigValue::Bool(true)),
                ("range_miss", ConfigValue::String("FILL".into())),
                ("range_fill_max_object_bytes", ConfigValue::Bool(true)),
                ("range_fill_max_object_bytes", ConfigValue::Int(-1)),
                ("warm_delegates", ConfigValue::String("yes".into())),
                ("watch_invalidation", ConfigValue::String("yes".into())),
            ] {
                // Exercise both a usable root and an open that would be refused.
                for network in [false, true] {
                    let _network =
                        network.then(|| ovstorage_cache::treat_as_network_filesystem(dir.path()));
                    let mut config = config(&root, policy);
                    config.insert(key.into(), value.clone());
                    let error = build_error(build(&factory, &config).await);
                    assert_eq!(
                        error.code(),
                        ErrorCode::InvalidArgument,
                        "{policy:?}: {key}"
                    );
                    assert!(error.message().contains(key));
                    assert!(!root.exists(), "{key} must be validated before open");
                }
            }
            let mut config = config(&root, policy);
            config.remove("cache_root");
            assert_eq!(
                build_error(build(&factory, &config).await).code(),
                ErrorCode::InvalidArgument
            );
        }
        assert!(logs.warnings().is_empty());
    }

    #[test]
    fn range_fill_policy_parser_and_descriptor_agree() {
        for policy in [RangeMiss::PassThrough, RangeMiss::Fill] {
            assert_eq!(RangeMiss::parse(policy.as_str()), Some(policy));
        }
        let descriptor = ByteCacheWrapperFactory::default().descriptor();
        let field = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "range_miss")
            .unwrap();
        assert!(!field.required);
        assert!(matches!(
            &field.kind,
            ConfigFieldKind::Enum { source: EnumSource::Static(values) }
                if values == &RangeMiss::ACCEPTED
        ));
        let bound = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "range_fill_max_object_bytes")
            .unwrap();
        assert!(!bound.required);
        assert!(matches!(bound.kind, ConfigFieldKind::Integer));
        let mut config = LayerConfig::new();
        config.insert("range_miss".into(), ConfigValue::String("invalid".into()));
        let error = range_fill(&config, None).unwrap_err();
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        for value in RangeMiss::ACCEPTED {
            assert!(error.message().contains(value));
        }
    }

    #[tokio::test]
    async fn range_miss_fill_requires_a_bound_no_larger_than_max_object_bytes() {
        let factory = ByteCacheWrapperFactory::default();
        for policy in [None, Some("fail"), Some("pass_through")] {
            for (range_miss, max_object_bytes, range_bound, expected) in [
                (None, None, None, None),
                (None, Some(100), None, None),
                (None, None, Some(50), None),
                (Some("pass_through"), Some(100), Some(50), None),
                (Some("fill"), Some(100), None, Some(100)),
                (Some("fill"), None, Some(50), Some(50)),
                (Some("fill"), Some(100), Some(50), Some(50)),
                (Some("fill"), Some(100), Some(100), Some(100)),
                (Some("fill"), Some(0), None, Some(0)),
                (Some("fill"), Some(100), Some(0), Some(0)),
            ] {
                let dir = tempfile::tempdir().unwrap();
                let root = dir.path().join("cache");
                let mut config = config(&root, policy);
                if let Some(value) = range_miss {
                    config.insert("range_miss".into(), ConfigValue::String(value.into()));
                }
                if let Some(value) = max_object_bytes {
                    config.insert("max_object_bytes".into(), ConfigValue::Int(value));
                }
                if let Some(value) = range_bound {
                    config.insert(
                        "range_fill_max_object_bytes".into(),
                        ConfigValue::Int(value),
                    );
                }
                assert_eq!(
                    range_fill(&config, max_object_bytes.map(|value| value as u64)).unwrap(),
                    expected,
                );
                let _wrapper = build(&factory, &config).await.unwrap();
                assert!(root.exists());
            }

            for (range_miss, max_object_bytes, range_bound) in [
                ("fill", None, None),
                ("fill", Some(100), Some(101)),
                ("pass_through", Some(100), Some(101)),
            ] {
                for network in [false, true] {
                    let dir = tempfile::tempdir().unwrap();
                    let root = dir.path().join("cache");
                    let _network =
                        network.then(|| ovstorage_cache::treat_as_network_filesystem(dir.path()));
                    let mut config = config(&root, policy);
                    config.insert("range_miss".into(), ConfigValue::String(range_miss.into()));
                    if let Some(value) = max_object_bytes {
                        config.insert("max_object_bytes".into(), ConfigValue::Int(value));
                    }
                    if let Some(value) = range_bound {
                        config.insert(
                            "range_fill_max_object_bytes".into(),
                            ConfigValue::Int(value),
                        );
                    }
                    let error = build_error(build(&factory, &config).await);
                    assert_eq!(error.code(), ErrorCode::InvalidArgument, "{policy:?}");
                    assert!(error.message().contains("range_fill_max_object_bytes"));
                    assert!(error.message().contains("max_object_bytes"));
                    assert!(!root.exists(), "range fill must be validated before open");
                }
            }
        }
    }

    #[tokio::test]
    async fn host_product_identity_keys_are_accepted() {
        let factory = ByteCacheWrapperFactory::default();
        for policy in [None, Some("fail"), Some("pass_through")] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("cache");
            let mut config = config(&root, policy);
            ovstorage_layer::product_identity::ProductIdentity::new(
                Some("cache-test".into()),
                Some("1.0".into()),
            )
            .apply(&mut config);
            let (_layer, warnings) = build_with_warnings(&root, build(&factory, &config)).await;
            assert!(
                ovstorage_cache::CacheConfig::new(&root)
                    .state_dir()
                    .join("index.sqlite")
                    .exists()
            );
            assert!(warnings.is_empty(), "{warnings:?}");
        }
    }

    #[tokio::test]
    async fn refused_network_root_forwards_unchanged_and_warns_only_at_build() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let network = ovstorage_cache::treat_as_network_filesystem(dir.path());
        let factory = ByteCacheWrapperFactory::default();
        for policy in [None, Some("fail")] {
            assert_eq!(
                build_error(build(&factory, &config(&root, policy)).await).code(),
                ErrorCode::NetworkFilesystemRefused
            );
        }
        drop(network);
        let logs = ThreadLogs::start();
        for capture in [false, true] {
            let network = ovstorage_cache::treat_as_network_filesystem(dir.path());
            logs.clear();
            let mut config = config(&root, Some("pass_through"));
            config.insert("watch_invalidation".into(), ConfigValue::Bool(true));
            let probe = Arc::new(Inner {
                capture,
                ..Inner::default()
            });
            let inner: LayerHandle = probe.clone();
            let wrapper = factory
                .create_wrapper("optional-cache", &config, inner.clone(), None)
                .await
                .unwrap();
            assert_eq!(wrapper.name(), "optional-cache");
            assert_eq!(wrapper.descriptor(), factory.descriptor());
            assert!(Arc::ptr_eq(wrapper.inner_layer().unwrap(), &inner));
            assert_eq!(wrapper.supports_buffered_write_capture(), capture);
            let warnings = logs.events_at(tracing::Level::WARN);
            assert_eq!(warnings.len(), 1);
            assert_eq!(
                warnings[0].field_text("cache_root"),
                Some(root.to_str().unwrap())
            );
            assert_eq!(
                warnings[0].field_text("code"),
                Some("NetworkFilesystemRefused")
            );
            assert!(
                warnings[0]
                    .field_text("reason")
                    .unwrap()
                    .contains("network filesystem")
            );
            let overrides = warnings[0].field_text("override").unwrap();
            assert!(overrides.contains("allow_network_filesystem = true"));
            assert!(overrides.contains("OVSTORAGE_ALLOW_NETWORK_FS=1"));

            assert!(!root.exists());
            drop(network);
            // A root made writable after construction must still be untouched.
            std::fs::create_dir(&root).unwrap();
            let cancel = CancellationToken::new();
            let error = wrapper
                .read(read_request(), Some(cancel.clone()))
                .await
                .err()
                .unwrap();
            assert_eq!(error.code(), ErrorCode::PermissionDenied);
            assert_eq!(error.message(), "inner read");
            assert!(cancel.is_cancelled());
            let cancel = CancellationToken::new();
            let error = wrapper
                .materialize(read_request(), Some(cancel.clone()))
                .await
                .err()
                .unwrap();
            assert_eq!(error.code(), ErrorCode::NotFound);
            assert_eq!(error.message(), "inner materialize");
            assert!(cancel.is_cancelled());
            let mut request = Request::new(WriteRequest {
                address: read_request().input.address,
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            });
            request.extensions = read_request().extensions;
            let cancel = CancellationToken::new();
            let error = wrapper
                .write(request, Some(cancel.clone()))
                .await
                .err()
                .unwrap();
            assert_eq!(error.code(), ErrorCode::Conflict);
            assert_eq!(error.message(), "inner write");
            assert!(cancel.is_cancelled());
            tokio::task::yield_now().await;
            assert_eq!(
                probe.root_queries.load(std::sync::atomic::Ordering::SeqCst),
                0
            );
            assert_eq!(logs.warnings().len(), 1);
            assert_eq!(std::fs::read_dir(&root).unwrap().count(), 0);
            std::fs::remove_dir(&root).unwrap();
        }
        // A fresh build over a usable root opens the cache in either policy.
        for policy in ["fail", "pass_through"] {
            logs.clear();
            build(&factory, &config(&root, Some(policy))).await.unwrap();
            assert!(
                ovstorage_cache::CacheConfig::new(&root)
                    .state_dir()
                    .join("index.sqlite")
                    .exists()
            );
            assert!(logs.warnings().is_empty());
        }
    }

    #[tokio::test]
    async fn filesystem_index_and_schema_failures_follow_the_policy() {
        for failure in ["root is a file", "index is a directory", "newer schema"] {
            let dir = tempfile::tempdir().unwrap();
            let root = dir.path().join("cache");
            let index = ovstorage_cache::CacheConfig::new(&root)
                .state_dir()
                .join("index.sqlite");
            match failure {
                "root is a file" => std::fs::write(&root, b"occupied").unwrap(),
                "index is a directory" => std::fs::create_dir_all(&index).unwrap(),
                "newer schema" => {
                    drop(
                        Cache::open(CacheConfig {
                            cache_root: root.clone(),
                        })
                        .unwrap(),
                    );
                    let conn = rusqlite::Connection::open(&index).unwrap();
                    conn.execute(
                        "UPDATE schema_version SET version = ?1 WHERE rowid = 1",
                        [ovstorage_cache::CURRENT_SCHEMA_VERSION + 1],
                    )
                    .unwrap();
                }
                _ => unreachable!(),
            }
            let factory = ByteCacheWrapperFactory::default();
            let default_error = build_error(build(&factory, &config(&root, None)).await);
            let fail_error = build_error(build(&factory, &config(&root, Some("fail"))).await);
            assert_eq!(default_error.code(), fail_error.code());
            let (_layer, warnings) =
                build_with_warnings(&root, build(&factory, &config(&root, Some("pass_through"))))
                    .await;
            assert_eq!(warnings.len(), 1, "{failure}");
            assert_eq!(
                warnings[0].field_text("code"),
                Some(format!("{:?}", default_error.code()).as_str())
            );
            assert_eq!(
                warnings[0].field_text("cache_root"),
                Some(root.to_str().unwrap())
            );
            assert!(
                warnings[0]
                    .field_text("reason")
                    .unwrap()
                    .contains(default_error.message())
            );
        }
    }

    #[tokio::test]
    async fn injected_cache_validates_policy_and_never_degrades() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: root.clone(),
            })
            .unwrap(),
        );
        let factory = ByteCacheWrapperFactory::with_cache(cache);
        let mut config = LayerConfig::new();
        config.insert(WHEN_UNUSABLE_KEY.into(), ConfigValue::Bool(true));
        assert_eq!(
            build_error(build(&factory, &config).await).code(),
            ErrorCode::InvalidArgument
        );
        config.insert(
            WHEN_UNUSABLE_KEY.into(),
            ConfigValue::String("pass_through".into()),
        );
        // Injected caches do not require or parse cache_root.
        config.insert("cache_root".into(), ConfigValue::Bool(false));
        build(&factory, &config).await.unwrap();
        let conn = rusqlite::Connection::open(
            ovstorage_cache::CacheConfig::new(&root)
                .state_dir()
                .join("index.sqlite"),
        )
        .unwrap();
        conn.execute("DROP TABLE entries", []).unwrap();
        let logs = ThreadLogs::start();
        assert_eq!(
            build_error(build(&factory, &config).await).code(),
            ErrorCode::StateRootUnavailable
        );
        assert!(logs.warnings().is_empty());
    }
}

#[cfg(test)]
mod when_unusable_tests {
    use std::path::Path;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use ovstorage_cache::{CURRENT_SCHEMA_VERSION, treat_as_network_filesystem};
    use ovstorage_test_log::ThreadLogs;

    use super::*;

    const INNER_BYTES: &[u8] = b"bytes from the inner layer";

    #[derive(Default)]
    struct StaticReadLayer {
        reads: AtomicUsize,
    }

    #[async_trait]
    impl Layer for StaticReadLayer {
        fn name(&self) -> &str {
            "static-read"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("static-read", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Ok(cached_object_info(
                request.input.address,
                INNER_BYTES.len() as u64,
                Some("inner-etag".into()),
            ))
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            self.reads.fetch_add(1, Ordering::SeqCst);
            Ok(ReadResult::Bytes {
                bytes: INNER_BYTES.to_vec(),
                info: cached_object_info(
                    request.input.address,
                    INNER_BYTES.len() as u64,
                    Some("inner-etag".into()),
                ),
            })
        }
    }

    fn config(cache_root: &Path, when_unusable: Option<ConfigValue>) -> LayerConfig {
        let mut config = LayerConfig::new();
        config.insert(
            "cache_root".into(),
            ConfigValue::String(cache_root.to_string_lossy().into_owned()),
        );
        if let Some(value) = when_unusable {
            config.insert(WHEN_UNUSABLE_KEY.into(), value);
        }
        config
    }

    async fn build(config: &LayerConfig, inner: LayerHandle) -> Result<LayerHandle> {
        ByteCacheWrapperFactory::default()
            .create_wrapper("optional-cache", config, inner, None)
            .await
    }

    async fn assert_inner_read(
        layer: &LayerHandle,
        inner: &StaticReadLayer,
        expected_reads: usize,
    ) {
        let address = Url::parse("test:///object").unwrap();
        let result = layer
            .read(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .unwrap();
        let ReadResult::Bytes { bytes, info } = result else {
            panic!("pass-through must preserve the inner byte result");
        };
        assert_eq!(bytes, INNER_BYTES);
        assert_eq!(
            info,
            cached_object_info(address, INNER_BYTES.len() as u64, Some("inner-etag".into()))
        );
        assert_eq!(inner.reads.load(Ordering::SeqCst), expected_reads);
    }

    #[tokio::test]
    async fn the_stack_identity_reaches_the_application_record() {
        use ovstorage_layer::{BackendFactory, LayerSpec, Stack};
        struct Backend;
        #[async_trait]
        impl BackendFactory for Backend {
            fn descriptor(&self) -> LayerKindDescriptor {
                StaticReadLayer::default().descriptor()
            }
            async fn create_backend(
                &self,
                _: &str,
                _: &LayerConfig,
                _: Option<CancellationToken>,
            ) -> Result<LayerHandle> {
                Ok(Arc::new(StaticReadLayer::default()))
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let mut spec = LayerSpec::wrapper("cache", BYTE_CACHE_KIND, "static-read");
        spec.config = config(dir.path(), None);
        let _stack = Stack::builder("cache")
            .product_identity(Some("Kit".into()), Some("107.1".into()))
            .wrapper_factory(Arc::new(ByteCacheWrapperFactory::default()))
            .backend_factory(Arc::new(Backend))
            .layer(spec)
            .layer(LayerSpec::backend("static-read", "static-read"))
            .build()
            .await
            .unwrap();
        let apps = CacheConfig::new(dir.path()).store_dir().join("apps");
        let files: Vec<_> = apps.read_dir().unwrap().collect();
        assert_eq!(files.len(), 1);
        assert_eq!(
            std::fs::read_to_string(files[0].as_ref().unwrap().path()).unwrap(),
            concat!(
                "name: Kit\nversion: 107.1\nlibrary: ",
                env!("CARGO_PKG_VERSION"),
                "\n"
            )
        );
    }

    #[tokio::test]
    async fn a_format_named_cache_root_fails_construction_in_both_modes() {
        let temp = tempfile::tempdir().unwrap();
        for policy in ["fail", "pass_through"] {
            let config = config(
                &temp.path().join(ovstorage_cache::FORMAT_DIR),
                Some(ConfigValue::String(policy.into())),
            );
            assert_build_error(&config, ErrorCode::InvalidArgument).await;
            assert_eq!(temp.path().read_dir().unwrap().count(), 0);
        }
    }

    async fn assert_build_error(config: &LayerConfig, expected: ErrorCode) -> Error {
        let error = build(config, Arc::new(StaticReadLayer::default()))
            .await
            .err()
            .expect("the cache build must fail");
        assert_eq!(error.code(), expected);
        error
    }

    fn assert_one_warning(logs: &ThreadLogs, cache_root: &Path, reason: &str) {
        let warnings = logs.warnings();
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(warnings[0].contains(&cache_root.display().to_string()));
        assert!(warnings[0].contains(reason), "{}", warnings[0]);
    }

    async fn assert_unusable_root(cache_root: &Path, expected: ErrorCode) {
        let logs = ThreadLogs::start();
        assert_build_error(&config(cache_root, None), expected).await;
        let error = assert_build_error(
            &config(cache_root, Some(ConfigValue::String("fail".into()))),
            expected,
        )
        .await;
        assert!(logs.warnings().is_empty());
        let inner = Arc::new(StaticReadLayer::default());
        let layer = build(
            &config(cache_root, Some(ConfigValue::String("pass_through".into()))),
            inner.clone(),
        )
        .await
        .unwrap();
        assert_one_warning(&logs, cache_root, error.message());
        assert_inner_read(&layer, &inner, 1).await;
        assert_one_warning(&logs, cache_root, error.message());
    }

    #[tokio::test]
    async fn network_root_passes_through_even_after_the_filesystem_recovers() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let network = treat_as_network_filesystem(dir.path());
        let logs = ThreadLogs::start();
        let inner = Arc::new(StaticReadLayer::default());
        let layer = build(
            &config(
                &cache_root,
                Some(ConfigValue::String("pass_through".into())),
            ),
            inner.clone(),
        )
        .await
        .unwrap();
        assert_one_warning(&logs, &cache_root, "network filesystem");
        let warnings = logs.warnings();
        assert!(warnings[0].contains("allow_network_filesystem"));
        assert!(warnings[0].contains("OVSTORAGE_ALLOW_NETWORK_FS"));
        assert_inner_read(&layer, &inner, 1).await;
        assert!(!cache_root.exists());
        for policy in [None, Some(ConfigValue::String("fail".into()))] {
            assert_build_error(
                &config(&cache_root, policy),
                ErrorCode::NetworkFilesystemRefused,
            )
            .await;
        }
        drop(network);
        assert_inner_read(&layer, &inner, 2).await;
        assert!(!cache_root.exists());
        assert_one_warning(&logs, &cache_root, "network filesystem");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_cache_open_lets_another_task_release_the_store_lock() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = CacheConfig::new(root).store_dir();
        std::fs::create_dir(&store).unwrap();
        let lock = std::fs::File::create_new(store.join("use.lock")).unwrap();
        lock.try_lock().unwrap();
        let _wait = ovstorage_cache::shorten_use_lock_wait(root, std::time::Duration::from_secs(1));
        // Only yielding the runtime during the open can let the release run.
        let release = tokio::spawn(async move { lock.unlock().unwrap() });
        build(&config(root, None), Arc::new(StaticReadLayer::default()))
            .await
            .unwrap();
        release.await.unwrap();
    }

    #[tokio::test]
    async fn a_store_held_exclusively_passes_through_and_holds_no_lock() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let store = CacheConfig::new(root).store_dir();
        std::fs::create_dir(&store).unwrap();
        let lock = std::fs::File::create_new(store.join("use.lock")).unwrap();
        lock.try_lock().unwrap();
        let _wait =
            ovstorage_cache::shorten_use_lock_wait(root, std::time::Duration::from_millis(100));
        for policy in [None, Some(ConfigValue::String("fail".into()))] {
            assert_build_error(&config(root, policy), ErrorCode::CacheLockContention).await;
        }
        let inner = Arc::new(StaticReadLayer::default());
        let (layer, warnings) = build_with_warnings(
            root,
            build(
                &config(root, Some(ConfigValue::String("pass_through".into()))),
                inner.clone(),
            ),
        )
        .await;
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert_eq!(warnings[0].field_text("code"), Some("CacheLockContention"));
        lock.unlock().unwrap();
        lock.try_lock().unwrap();
        assert_inner_read(&layer, &inner, 1).await;
    }

    #[tokio::test]
    async fn unwritable_root_passes_through() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        std::fs::write(&cache_root, b"").unwrap();
        // A regular file in the directory path maps to Transient in map_io.
        assert_unusable_root(&cache_root, ErrorCode::Transient).await;
        assert!(cache_root.is_file());
    }

    #[tokio::test]
    async fn incompatible_release_passes_through() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        drop(
            Cache::open(CacheConfig {
                cache_root: cache_root.clone(),
            })
            .unwrap(),
        );
        let conn = rusqlite::Connection::open(
            ovstorage_cache::CacheConfig::new(&cache_root)
                .state_dir()
                .join("index.sqlite"),
        )
        .unwrap();
        conn.execute(
            "UPDATE schema_version SET version = ?1",
            [CURRENT_SCHEMA_VERSION + 1],
        )
        .unwrap();
        drop(conn);
        let error = assert_build_error(&config(&cache_root, None), ErrorCode::Unsupported).await;
        assert!(error.message().contains("newer than supported"));
        assert_unusable_root(&cache_root, ErrorCode::Unsupported).await;
    }

    #[tokio::test]
    async fn unopenable_index_passes_through() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        std::fs::create_dir_all(ovstorage_cache::CacheConfig::new(&cache_root).state_dir())
            .unwrap();
        std::fs::write(
            ovstorage_cache::CacheConfig::new(&cache_root)
                .state_dir()
                .join("index.sqlite"),
            b"not a SQLite database",
        )
        .unwrap();
        assert_unusable_root(&cache_root, ErrorCode::StateRootUnavailable).await;
    }

    #[tokio::test]
    async fn malformed_config_fails_in_both_modes_without_opening_or_warning() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let logs = ThreadLogs::start();
        for policy in [None, Some("fail"), Some("pass_through")] {
            for (key, value) in [
                (WHEN_UNUSABLE_KEY, ConfigValue::Int(5)),
                (WHEN_UNUSABLE_KEY, ConfigValue::String("maybe".into())),
                ("state_root", ConfigValue::String("unused".into())),
                ("cache_root", ConfigValue::Int(7)),
                ("max_bytes", ConfigValue::String("x".into())),
            ] {
                let mut config = config(&cache_root, policy.map(|p| ConfigValue::String(p.into())));
                config.insert(key.into(), value);
                let error = assert_build_error(&config, ErrorCode::InvalidArgument).await;
                assert!(error.message().contains(key), "{policy:?}: {error}");
                assert!(!cache_root.exists(), "{policy:?}: {key}");
                assert!(logs.warnings().is_empty(), "{policy:?}: {key}");
            }
        }
        assert!(
            ByteCacheWrapperFactory::default()
                .descriptor()
                .config_schema
                .iter()
                .any(|field| field.key == WHEN_UNUSABLE_KEY)
        );
    }
}

#[cfg(test)]
mod list_stream_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::StreamExt as _;

    use super::*;

    const STREAM_ITEMS: usize = 128;
    const CONSUMED_ITEMS: usize = 3;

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

    fn item(index: usize) -> ObjectInfo {
        ObjectInfo::from((
            Url::parse(&format!("test:///root/item-{index}")).unwrap(),
            BackendItemInfo {
                kind: ObjectKind::File,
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
    async fn a_state_root_key_is_refused_with_where_the_index_lives() {
        // The index lives in `<cache_root>/ovcache-1/state`. A config that still names a
        // separate `state_root` is refused before any cache opens, and the
        // error says where the index lives.
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let mut config = LayerConfig::new();
        config.insert(
            "cache_root".to_string(),
            ConfigValue::String(cache_root.to_string_lossy().into_owned()),
        );
        config.insert(
            "state_root".to_string(),
            ConfigValue::String(dir.path().join("state").to_string_lossy().into_owned()),
        );
        let error = match ByteCacheWrapperFactory::default()
            .create_wrapper(
                "byte-cache",
                &config,
                Arc::new(PullListingLayer {
                    counters: FlowCounters::default(),
                }),
                None,
            )
            .await
        {
            Ok(_) => panic!("a byte_cache config with `state_root` must be refused"),
            Err(error) => error,
        };
        assert_eq!(error.code(), ErrorCode::InvalidArgument);
        let state_dir = ovstorage_cache::CacheConfig::new(&cache_root).state_dir();
        assert!(
            error.message().contains("is not carried over")
                && error.message().contains(&state_dir.display().to_string()),
            "the refusal names the store index: {}",
            error.message()
        );
        assert!(!cache_root.exists(), "a refused config must open no cache");
        // A host refuses a key the kind does not declare before it calls this
        // factory, so the key stays declared, marked retired and out of the
        // common fields, for the refusal above to be the one an operator sees.
        let descriptor = ByteCacheWrapperFactory::default().descriptor();
        let field = descriptor
            .config_schema
            .iter()
            .find(|field| field.key == "state_root")
            .expect("`state_root` is declared so a host passes it to the factory");
        assert!(field.advanced, "a retired key is not a common field");
        assert!(
            field.display_name.contains("retired")
                && field
                    .help
                    .as_deref()
                    .is_some_and(|help| help.starts_with("Retired")),
            "the descriptor must say `state_root` is retired: {field:?}"
        );
    }

    /// The layer factory refuses a `cache_root` on a network filesystem with
    /// no key set, opens it with `allow_network_filesystem = true`, and
    /// refuses a wrong-typed value rather than reading it as `false`.
    #[tokio::test]
    async fn the_layer_refuses_a_network_cache_root_unless_the_key_allows_it() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let _network = ovstorage_cache::treat_as_network_filesystem(dir.path());
        let layer = |allow: Option<ConfigValue>| {
            let mut config = LayerConfig::new();
            config.insert(
                "cache_root".to_string(),
                ConfigValue::String(cache_root.to_string_lossy().into_owned()),
            );
            if let Some(allow) = allow {
                config.insert(ALLOW_NETWORK_FILESYSTEM_KEY.to_string(), allow);
            }
            config
        };
        let build = |config: LayerConfig| async move {
            ByteCacheWrapperFactory::default()
                .create_wrapper(
                    "byte-cache",
                    &config,
                    Arc::new(PullListingLayer {
                        counters: FlowCounters::default(),
                    }),
                    None,
                )
                .await
        };

        let refused = match build(layer(None)).await {
            Ok(_) => panic!("a network cache_root must be refused by default"),
            Err(error) => error,
        };
        assert_eq!(refused.code(), ErrorCode::NetworkFilesystemRefused);
        assert!(
            refused.message().contains(ALLOW_NETWORK_FILESYSTEM_KEY),
            "the refusal names the key that overrides it: {}",
            refused.message()
        );
        assert!(!cache_root.exists(), "a refused layer must open no cache");

        let wrong = match build(layer(Some(ConfigValue::String("yes".into())))).await {
            Ok(_) => panic!("a non-boolean override must be refused"),
            Err(error) => error,
        };
        assert_eq!(wrong.code(), ErrorCode::InvalidArgument);

        if let Err(error) = build(layer(Some(ConfigValue::Bool(true)))).await {
            panic!("`allow_network_filesystem = true` must open the root: {error:?}");
        }
        assert!(
            ovstorage_cache::CacheConfig::new(&cache_root)
                .state_dir()
                .exists()
        );
        assert!(
            ByteCacheWrapperFactory::default()
                .descriptor()
                .config_schema
                .iter()
                .any(|field| field.key == ALLOW_NETWORK_FILESYSTEM_KEY),
            "the descriptor offers the override"
        );
    }

    #[tokio::test]
    async fn streaming_invariant_passes_entries_without_cache_accumulation() {
        let counters = FlowCounters::default();
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open(CacheConfig {
                cache_root: dir.path().join("cache"),
            })
            .unwrap(),
        );
        let entries_before = cache.status().unwrap().entries;
        let wrapper = ByteCacheWrapperFactory::with_cache(Arc::clone(&cache))
            .create_wrapper(
                "byte-cache",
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
        assert_eq!(
            cache.status().unwrap().entries,
            entries_before,
            "streaming a listing must not write byte-cache state"
        );
    }
}

#[cfg(test)]
mod generation_registry_tests {
    //! The generations map is bounded by in-flight tees, not by
    //! lifetime mutation cardinality, while the resurrection guard still
    //! fires. These exercise the registry primitives directly (the map is a
    //! private field, so an integration test can't observe its size).
    use super::*;

    fn registry() -> Arc<Mutex<GenerationMap>> {
        Arc::new(Mutex::new(GenerationMap::new()))
    }

    fn len(generations: &Mutex<GenerationMap>) -> usize {
        generations.lock().unwrap().len()
    }

    fn generation_of(generations: &Mutex<GenerationMap>, address: &Url) -> Option<u64> {
        generations
            .lock()
            .unwrap()
            .get(address.as_str())
            .map(|entry| entry.generation)
    }

    #[test]
    fn mutation_without_active_tee_neither_bumps_nor_leaks() {
        let generations = registry();
        let address = Url::parse("mem:///obj").unwrap();

        // No registration: a mutation must not insert an entry (the leak
        // was one String+u64 per distinct mutated address).
        bump_generation_key(&generations, address.as_str());
        assert_eq!(len(&generations), 0, "an untracked mutation must not leak");
        assert_eq!(generation_of(&generations, &address), None);
    }

    #[tokio::test]
    async fn registration_bounds_the_map_and_the_guard_fires() {
        let generations = registry();
        let address = Url::parse("mem:///obj").unwrap();

        // A tee registers: the entry exists only for the tee's lifetime.
        let (registration, start) = TeeRegistration::register(generations.clone(), &address).await;
        assert_eq!(start, 0);
        assert_eq!(len(&generations), 1);

        // A mutation during the in-flight tee bumps the registered slot, so the
        // commit-time check sees a changed generation and drops the fill.
        bump_generation_key(&generations, address.as_str());
        assert_eq!(registration.current(), 1);
        assert_ne!(
            registration.current(),
            start,
            "a mutation during the tee must invalidate its commit"
        );

        // Dropping the last registration removes the entry: the map is bounded
        // by in-flight tees, not lifetime mutation cardinality.
        drop(registration);
        assert_eq!(len(&generations), 0, "the map empties once the tee ends");

        // A post-tee mutation is untracked again — no resurrection of the slot.
        bump_generation_key(&generations, address.as_str());
        assert_eq!(len(&generations), 0);
    }

    #[tokio::test]
    async fn overlapping_tees_share_one_refcounted_slot() {
        let generations = registry();
        let address = Url::parse("mem:///obj").unwrap();

        let (first, _) = TeeRegistration::register(generations.clone(), &address).await;
        let (second, _) = TeeRegistration::register(generations.clone(), &address).await;
        assert_eq!(len(&generations), 1, "overlapping tees share one slot");

        // The slot survives while any tee is registered.
        drop(first);
        assert_eq!(len(&generations), 1, "the slot lives while a tee remains");
        drop(second);
        assert_eq!(len(&generations), 0, "the last tee drop clears the slot");
    }

    #[tokio::test]
    async fn subtree_bump_hits_only_registered_children() {
        let generations = registry();
        let child = Url::parse("mem:///dir/child").unwrap();
        let sibling = Url::parse("mem:///dir2/child").unwrap();

        let (_child, _) = TeeRegistration::register(generations.clone(), &child).await;
        let (_sibling, _) = TeeRegistration::register(generations.clone(), &sibling).await;

        // A directory-shaped mutation bumps only the tees under the `/`-bounded
        // prefix — the sibling outside it is untouched (for subtree clears).
        SubtreeSweep::Invalidate
            .fence(&generations, &Url::parse("mem:///dir/").unwrap())
            .unwrap();
        assert_eq!(generation_of(&generations, &child), Some(1));
        assert_eq!(generation_of(&generations, &sibling), Some(0));
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures seed the cache directly"
)]
mod tee_finalize_tests {
    //! The post-commit generation re-check. A streamed
    //! write-through tee whose generation is bumped/cleared *during* the commit
    //! window (after the pre-commit guard passes, before publication) must NOT
    //! publish — its committed content row is discarded and the availability entry
    //! is cleared, so a concurrent delete/newer-write wins and later reads cannot
    //! resurrect the stale bytes under the lost-backing fallback.
    //!
    //! The commit window is internal to `streamed_write_through` and not
    //! deterministically reachable via real concurrency (a bump during the inner
    //! write lands before the pre-commit guard, not inside the post-commit
    //! window). So these drive the extracted finalize primitive directly, forcing
    //! the mismatch synchronously via the generation-registration seam — exactly
    //! the branch the production `finalize_committed_tee` executes.
    use super::*;

    fn open_cache() -> (Arc<AvailabilityCache>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = Cache::open(CacheConfig {
            cache_root: dir.path().join("cache"),
        })
        .expect("cache opens");
        (AvailabilityCache::from_cache(Arc::new(cache)), dir)
    }

    #[tokio::test]
    async fn a_refused_publish_keeps_a_row_naming_the_same_validator() {
        // Two cache-miss reads of one hot address snapshot the same bytes and
        // prove the same validator. The first publishes; the second's fenced
        // swap then refuses, because the row holds the first's nonce. Removing
        // the row there empties the fallback for a correct, current entry --
        // and under sustained read concurrency it empties it for exactly the
        // hottest objects.
        let (cache, dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///hot").unwrap();

        let shared = snapshot_avail(&cache, partition, &address).await;
        let first = record_latest_impl(&cache, partition, &address, shared.clone(), "v1").await;
        assert_eq!(first, PublishOutcome::Settled);

        // The second read, fenced on the same pre-read bytes.
        let second = record_latest_impl(&cache, partition, &address, shared, "v1").await;

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "a refusal by a publisher of the SAME validator must not empty the fallback"
        );
        assert_eq!(
            second,
            PublishOutcome::Settled,
            "the row names this read's validator, so its guard may disarm"
        );
        drop(dir);
    }

    #[test]
    fn budget_admission_scales_the_row_with_the_etag() {
        // A fixed reserve is wrong in both directions, and only a pair of cases
        // whose answers DIFFER for the same body and budget can tell an exact
        // width from a guess: one etag must fit and a longer one must not.
        let short = "v1";
        let long = "v-".to_string() + &"e".repeat(60);
        let body = 64_u64;

        let budget = body + (AVAIL_HEADER_LEN + short.len()) as u64;
        assert!(
            fits_alongside_its_row(body, short, Some(budget)),
            "the pair fits exactly"
        );
        assert!(
            !fits_alongside_its_row(body, short, Some(budget - 1)),
            "one byte short, it does not"
        );
        assert!(
            !fits_alongside_its_row(body, &long, Some(budget)),
            "the same body and budget must be refused for a longer etag: a \
             reserve that admits both cannot be measuring the row"
        );

        // And the longer etag fits once the budget covers its own row.
        let wider = body + (AVAIL_HEADER_LEN + long.len()) as u64;
        assert!(fits_alongside_its_row(body, &long, Some(wider)));
        assert!(
            fits_alongside_its_row(body, &long, None),
            "no budget, no limit"
        );
    }

    #[tokio::test]
    async fn guard_diagnostics_name_a_redacted_address() {
        // The guards' diagnostics used to carry the composite index key, which
        // embeds the raw URL. A URL can carry userinfo or a signed-URL
        // credential, and the `MutationGuard::arm` line is a WARN reachable
        // under ordinary ENOSPC or SQLITE_BUSY contention, so enabling logs
        // would disclose them.
        let (cache, _dir) = open_cache();
        let address =
            Url::parse("https://user:secret@example.com/obj?X-Amz-Signature=deadbeef").unwrap();
        let clear = AvailabilityClear::new(&cache, "p", &address);
        assert!(
            !clear.address.contains("secret"),
            "userinfo must not reach a log line: {}",
            clear.address
        );
        assert!(
            !clear.address.contains("deadbeef"),
            "a signed-URL credential must not reach a log line: {}",
            clear.address
        );
        assert!(
            clear.address.contains("example.com"),
            "the redacted form must still identify the object: {}",
            clear.address
        );
    }

    #[tokio::test]
    async fn racing_tee_commit_is_discarded_not_published() {
        let (cache, _dir) = open_cache();
        let generations = Arc::new(Mutex::new(GenerationMap::new()));
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let etag = "etag-race";
        let content_key = content_cache_key(partition, &address, etag);

        // The tee has already committed its content row (commit_to published it).
        cache
            .put(&content_key, b"stale-tee-bytes")
            .expect("seed row");

        // A tee is in-flight; capture its start generation.
        let (registration, start) = TeeRegistration::register(generations.clone(), &address).await;
        // A concurrent mutation lands DURING the commit window: it bumps the
        // registered slot (as a delete/newer-write would).
        bump_generation_key(&generations, address.as_str());
        assert_ne!(registration.current(), start, "the slot was bumped");

        // Finalize with the post-commit re-check: the generation moved, so the row
        // must be discarded and no validator published.
        finalize_committed_tee_impl(
            &cache,
            partition,
            &generations,
            &address,
            TeeCommit {
                snapshot: snapshot_avail(&cache, partition, &address).await,
                etag,
                current_generation: registration.current(),
                start_generation: start,
            },
        )
        .await
        .expect("finalize");

        assert!(
            cache
                .get_entry_async(&content_key)
                .await
                .expect("lookup")
                .is_none(),
            "the stale tee's committed content row must be discarded"
        );
        assert!(
            last_known_validator_impl(&cache, partition, &address)
                .await
                .is_none(),
            "no availability validator may be published for the racing tee"
        );
    }

    #[tokio::test]
    async fn non_racing_tee_commit_publishes() {
        let (cache, _dir) = open_cache();
        let generations = Arc::new(Mutex::new(GenerationMap::new()));
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let etag = "etag-clean";
        let content_key = content_cache_key(partition, &address, etag);

        cache.put(&content_key, b"fresh-bytes").expect("seed row");
        let (registration, start) = TeeRegistration::register(generations.clone(), &address).await;
        // No concurrent mutation: the generation is unchanged at commit.
        assert_eq!(registration.current(), start);

        finalize_committed_tee_impl(
            &cache,
            partition,
            &generations,
            &address,
            TeeCommit {
                snapshot: snapshot_avail(&cache, partition, &address).await,
                etag,
                current_generation: registration.current(),
                start_generation: start,
            },
        )
        .await
        .expect("finalize");

        assert!(
            cache
                .get_entry_async(&content_key)
                .await
                .expect("lookup")
                .is_some(),
            "the non-racing commit keeps its content row"
        );
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some(etag.to_string()),
            "the non-racing commit publishes its validator"
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures seed the cache directly"
)]
mod availability_index_tests {
    //! The availability index's publication integrity: the fence a read-path
    //! fill publishes under, its behaviour when the row moves underneath the
    //! read (mutation, eviction, subtree removal, delete/re-upload cycles), and
    //! the abandoned availability and content namespaces that keep earlier row
    //! encodings and pre-strength bodies from being reused.
    use super::*;
    use ovstorage_cache::CompareAndPutPhase;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn only_a_pin_naming_the_proved_validator_is_admitted() {
        let mut probe = ValidatorProbe::silent();
        assert!(pin_admits(None, &probe));
        assert!(!pin_admits(Some("v1"), &probe));
        assert!(!pin_admits(Some(""), &probe));

        probe.validator = Some("v1".to_string());
        assert!(pin_admits(None, &probe));
        assert!(!pin_admits(Some("v1"), &probe));

        probe.observed_info = Some(cached_object_info(
            Url::parse("mem:///obj").unwrap(),
            0,
            Some("v1".to_string()),
        ));
        assert!(pin_admits(None, &probe));
        assert!(pin_admits(Some("v1"), &probe));
        assert!(!pin_admits(Some("v2"), &probe));
        assert!(!pin_admits(Some(""), &probe));

        probe.validator = None;
        assert!(pin_admits(None, &probe));
        assert!(!pin_admits(Some("v1"), &probe));
    }

    #[test]
    fn skipped_stat_defers_pin_admission_to_the_result() {
        let probe = ValidatorProbe::skipped();
        let proof = ProvenValidator {
            key: "v2".into(),
            implicit_size: None,
            stored: EntryValidator {
                etag: Some(EntryEtag::Strong("v2".into())),
                mtime_ns: None,
            },
        };
        for (pin, may_fill) in [
            (None, true),
            (Some("v2"), true),
            (Some("v1"), false),
            (Some(""), false),
        ] {
            assert!(pin_admits(pin, &probe));
            assert_eq!(result_honours_pin(pin, &proof), may_fill);
        }
    }

    fn open_cache() -> (Arc<AvailabilityCache>, tempfile::TempDir) {
        open_capped_cache(None)
    }

    fn open_capped_cache(max_bytes: Option<u64>) -> (Arc<AvailabilityCache>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = Cache::open_with_options(
            CacheConfig {
                cache_root: dir.path().join("cache"),
            },
            CacheOptions {
                max_bytes,
                ..CacheOptions::default()
            },
        )
        .expect("cache opens");
        (AvailabilityCache::from_cache(Arc::new(cache)), dir)
    }

    fn generations() -> Arc<Mutex<GenerationMap>> {
        Arc::new(Mutex::new(GenerationMap::new()))
    }

    struct StatInfoLayer {
        info: ObjectInfo,
    }

    #[async_trait::async_trait]
    impl Layer for StatInfoLayer {
        fn name(&self) -> &str {
            "stat-info"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("stat-info", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            _request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Ok(self.info.clone())
        }
    }

    struct StaticReadLayer {
        info: ObjectInfo,
        bytes: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl Layer for StaticReadLayer {
        fn name(&self) -> &str {
            "static-read"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("static-read", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            _request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Ok(self.info.clone())
        }

        async fn read(
            &self,
            _request: Request<ReadRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            Ok(ReadResult::Bytes {
                bytes: self.bytes.clone(),
                info: self.info.clone(),
            })
        }
    }

    struct RedirectingDirectoryCopyLayer {
        steps: AtomicUsize,
        bytes: Vec<u8>,
    }

    #[async_trait::async_trait]
    impl Layer for RedirectingDirectoryCopyLayer {
        fn name(&self) -> &str {
            "redirecting-copy"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("redirecting-copy", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            _request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Err(Error::new(ErrorCode::Transient, "stat outage"))
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            Ok(ReadResult::Bytes {
                bytes: self.bytes.clone(),
                info: cached_object_info(
                    request.input.address,
                    self.bytes.len() as u64,
                    Some("v2".to_string()),
                ),
            })
        }

        async fn copy(
            &self,
            _request: Request<CopyRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            Ok(WriteStep::Redirects(WriteRedirectBatch {
                continuation: b"copy".to_vec(),
                redirects: Vec::new(),
            }))
        }

        async fn continue_write(
            &self,
            request: Request<ContinueWriteRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            if self.steps.fetch_add(1, Ordering::SeqCst) == 0 {
                Ok(WriteStep::Redirects(WriteRedirectBatch {
                    continuation: b"copy".to_vec(),
                    redirects: Vec::new(),
                }))
            } else {
                Ok(WriteStep::Done(WriteResult {
                    info: cached_object_info(request.input.address, 0, Some("v2".to_string())),
                }))
            }
        }
    }

    struct StagingDirectoryCopyLayer {
        destination: Url,
        published: Mutex<HashMap<Url, (ObjectInfo, Vec<u8>)>>,
        staged: Mutex<HashMap<Url, Vec<u8>>>,
        steps: AtomicUsize,
    }

    impl StagingDirectoryCopyLayer {
        fn execute_redirect(&self, redirect: &WriteRedirect) -> RedirectResult {
            assert_eq!(redirect.request.method, "PUT");
            let path = redirect
                .request
                .url
                .strip_prefix("https://storage.test/staging")
                .expect("redirect targets private staging");
            let address = Url::parse(&format!("mem://{path}")).unwrap();
            assert_ne!(address, self.destination);
            assert!(self.published.lock().unwrap().contains_key(&address));
            let RedirectBodySource::Inline(bytes) = &redirect.body_source else {
                panic!("the staged redirect must carry its bytes");
            };
            self.staged.lock().unwrap().insert(address, bytes.clone());
            RedirectResult {
                status_code: 200,
                captured_headers: Vec::new(),
                captured_body: Vec::new(),
            }
        }
    }

    #[async_trait::async_trait]
    impl Layer for StagingDirectoryCopyLayer {
        fn name(&self) -> &str {
            "staging-directory-copy"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("staging-directory-copy", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Ok(self.published.lock().unwrap()[&request.input.address]
                .0
                .clone())
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            let (info, bytes) = self.published.lock().unwrap()[&request.input.address].clone();
            Ok(ReadResult::Bytes { bytes, info })
        }

        async fn copy(
            &self,
            _request: Request<CopyRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            Ok(WriteStep::Redirects(WriteRedirectBatch {
                continuation: b"stage".to_vec(),
                redirects: Vec::new(),
            }))
        }

        async fn continue_write(
            &self,
            request: Request<ContinueWriteRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            self.steps.fetch_add(1, Ordering::SeqCst);
            if request.input.redirects.continuation == b"stage" {
                let expires_at = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
                let redirects = self
                    .published
                    .lock()
                    .unwrap()
                    .keys()
                    .filter(|address| **address != self.destination)
                    .map(|address| WriteRedirect {
                        request: HttpRequest {
                            method: "PUT".to_string(),
                            url: format!("https://storage.test/staging{}", address.path()),
                            headers: Vec::new(),
                        },
                        body_source: RedirectBodySource::Inline(b"staged v2 bytes".to_vec()),
                        result_capture: ResultCapture::default(),
                        expires_at,
                        scope: RedirectScope {
                            physical_url_prefix: "https://storage.test/staging/".to_string(),
                            operations: AccessOps {
                                write: true,
                                ..Default::default()
                            },
                            expires_at,
                            credential: RedirectCredential::None,
                        },
                        audit_id: String::new(),
                        policy_epoch: 0,
                    })
                    .collect();
                return Ok(WriteStep::Redirects(WriteRedirectBatch {
                    continuation: b"publish".to_vec(),
                    redirects,
                }));
            }

            assert_eq!(request.input.redirects.continuation, b"publish");
            let mut staged = self.staged.lock().unwrap();
            assert_eq!(request.input.results.results.len(), staged.len());
            assert!(!staged.is_empty());
            assert!(
                request
                    .input
                    .results
                    .results
                    .iter()
                    .all(|result| result.status_code == 200)
            );
            let mut published = self.published.lock().unwrap();
            for (address, bytes) in staged.drain() {
                let info =
                    cached_object_info(address.clone(), bytes.len() as u64, Some("v2".to_string()));
                published.insert(address, (info, bytes));
            }
            let info = &mut published.get_mut(&self.destination).unwrap().0;
            info.etag = Some("v2".to_string());
            Ok(WriteStep::Done(WriteResult { info: info.clone() }))
        }
    }

    struct PausingContinueWriteLayer {
        redirects: bool,
        entered: tokio::sync::Notify,
        resume: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl Layer for PausingContinueWriteLayer {
        fn name(&self) -> &str {
            "pausing-continue-write"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("pausing-continue-write", LayerType::Backend, false)
        }

        async fn watch_directory(
            &self,
            _: Request<WatchDirectoryRequest>,
            _: Option<CancellationToken>,
        ) -> Result<ChangeStream> {
            Ok(ChangeStream::from_stream(futures::stream::pending()))
        }

        async fn continue_write(
            &self,
            request: Request<ContinueWriteRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            self.entered.notify_one();
            self.resume.notified().await;
            if self.redirects {
                Ok(WriteStep::Redirects(request.input.redirects))
            } else {
                Err(Error::new(ErrorCode::Transient, "continuation failed"))
            }
        }
    }

    struct DirectoryMutationLayer {
        on_mutation: Box<dyn Fn(&Url) + Send + Sync>,
    }

    #[async_trait::async_trait]
    impl Layer for DirectoryMutationLayer {
        fn name(&self) -> &str {
            "directory-mutation"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("directory-mutation", LayerType::Backend, false)
        }

        async fn watch_directory(
            &self,
            _: Request<WatchDirectoryRequest>,
            _: Option<CancellationToken>,
        ) -> Result<ChangeStream> {
            Ok(ChangeStream::from_iter(std::iter::once(Ok(
                ChangeEvent::Lapsed { since: None },
            ))))
        }

        async fn continue_write(
            &self,
            request: Request<ContinueWriteRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            (self.on_mutation)(&request.input.address);
            Ok(WriteStep::Done(WriteResult {
                info: cached_object_info(request.input.address, 0, Some("v2".to_string())),
            }))
        }

        async fn copy(
            &self,
            request: Request<CopyRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteStep> {
            (self.on_mutation)(&request.input.destination);
            Ok(WriteStep::Done(WriteResult {
                info: cached_object_info(request.input.destination, 0, Some("v2".to_string())),
            }))
        }

        async fn rename(
            &self,
            request: Request<RenameRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<()> {
            (self.on_mutation)(&request.input.destination);
            Ok(())
        }

        async fn delete_directory(
            &self,
            request: Request<DeleteDirectoryRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<()> {
            (self.on_mutation)(&request.input.address);
            Ok(())
        }
    }

    struct PublishBetweenSettlementsLayer {
        info: ObjectInfo,
        cache: Arc<AvailabilityCache>,
    }

    #[async_trait::async_trait]
    impl Layer for PublishBetweenSettlementsLayer {
        fn name(&self) -> &str {
            "publish-between-settlements"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            crate::layers::descriptor("publish-between-settlements", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            _request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            Ok(self.info.clone())
        }

        async fn read(
            &self,
            request: Request<ReadRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            let etag = "later-strong";
            self.cache
                .put(
                    &content_cache_key("p", &request.input.address, etag),
                    b"new bytes",
                )
                .expect("stage the concurrent fill's content");
            let snapshot = snapshot_avail(&self.cache, "p", &request.input.address).await;
            assert_eq!(
                record_latest_impl(&self.cache, "p", &request.input.address, snapshot, etag,).await,
                PublishOutcome::Settled,
                "the concurrent strong fill publishes between settlements"
            );
            Ok(ReadResult::Bytes {
                bytes: b"untrusted bytes".to_vec(),
                info: self.info.clone(),
            })
        }
    }

    fn wrapper_with_inner(cache: Arc<AvailabilityCache>, inner: LayerHandle) -> ByteCacheWrapper {
        ByteCacheWrapper {
            name: "byte-cache-test".to_string(),
            descriptor: ByteCacheWrapperFactory::default().descriptor(),
            watch_state: CacheWatchState::new(false),
            route_validators: Arc::new(RouteValidators::new()),
            in_place_roots: Mutex::default(),
            #[cfg(test)]
            fill_clock: None,
            route_discovery: Mutex::default(),
            fill_skip_warnings: Mutex::default(),
            inner,
            cache,
            partition: "p".to_string(),
            lost_backing_fallback: false,
            max_object_bytes: None,
            range_fill: None,
            range_fills: Arc::new(Mutex::new(HashMap::new())),
            max_cache_bytes: None,
            warm_delegates: false,
            generations: generations(),
        }
    }

    mod route_learning {
        use super::*;

        #[derive(Default)]
        struct CountingObserver(AtomicUsize);

        impl ovstorage_cache::Observer for CountingObserver {
            fn on_lookup(&self, _: ovstorage_cache::LookupOutcome) {
                self.0.fetch_add(1, Ordering::SeqCst);
            }
        }

        struct InPlaceInner {
            source: PathBuf,
            strength: Mutex<EtagStrength>,
            stat_etag: Mutex<Option<String>>,
            requested_stat_fields: Mutex<Option<Vec<InfoFields>>>,
            checkpoint_stat_etag: Mutex<Option<String>>,
            last_read: Mutex<Option<ReadOptions>>,
            last_materialize: Mutex<Option<ReadOptions>>,
            next_stat_error: Mutex<Option<ErrorCode>>,
            next_watch: Mutex<Option<ChangeStream>>,
            result_etag: Mutex<Option<String>>,
            result_strength: Mutex<Option<EtagStrength>>,
            stat_size_mtime: Mutex<Option<(u64, std::time::SystemTime)>>,
            result_size_mtime: Mutex<Option<(u64, std::time::SystemTime)>>,
            result_system_metadata: Mutex<Option<HashMap<String, String>>>,
            force_async_root_info: std::sync::atomic::AtomicBool,
            next_root_error: Mutex<Option<ErrorCode>>,
            root_info: Mutex<Result<RootInfo>>,
            /// When set, `root_info_for` selects the most specific covering
            /// root here and `list_address_roots` publishes the table.
            route_table: Mutex<Option<Vec<RootInfo>>>,
            route_updates:
                Mutex<Option<futures::channel::mpsc::UnboundedReceiver<Result<RootInfoChange>>>>,
            root_listings: AtomicUsize,
            root_queries: AtomicUsize,
            pause_root_query: Mutex<Option<tokio::sync::oneshot::Sender<CancellationToken>>>,
            stats: AtomicUsize,
            reads: AtomicUsize,
            materializes: AtomicUsize,
            pause_stat: Mutex<Option<Arc<tokio::sync::Barrier>>>,
            before_materialize: Mutex<Option<Arc<tokio::sync::Barrier>>>,
            before_read: Mutex<Option<Arc<tokio::sync::Barrier>>>,
            before_write: Mutex<Option<Arc<tokio::sync::Barrier>>>,
            pause_materialize: Mutex<Option<Arc<tokio::sync::Barrier>>>,
            before_source_cleanup: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
            /// Transfer slots a `/stream` read holds until its stream is dropped.
            stream_slots: Mutex<Option<Arc<tokio::sync::Semaphore>>>,
            read_options: Mutex<Vec<ReadOptions>>,
        }

        struct StagedSource {
            path: PathBuf,
            before_cleanup: Option<Arc<dyn Fn() + Send + Sync>>,
        }

        impl Drop for StagedSource {
            fn drop(&mut self) {
                if let Some(before_cleanup) = &self.before_cleanup {
                    before_cleanup();
                }
                std::fs::remove_file(&self.path).unwrap();
            }
        }

        impl InPlaceInner {
            fn delegate(&self, address: Url) -> Result<LocalDelegate> {
                if address.path() == "/missing" {
                    return Err(Error::new(ErrorCode::NotFound, "missing"));
                }
                if address.path() == "/refused" {
                    return Err(Error::new(ErrorCode::PermissionDenied, "refused"));
                }
                if !self.source.exists() {
                    return Err(Error::new(ErrorCode::Transient, "backing store offline"));
                }
                let (path, guard) = if address.path() == "/cold/staged" {
                    let path = self.source.with_extension("staged");
                    std::fs::copy(&self.source, &path).unwrap();
                    let guard = Arc::new(StagedSource {
                        path: path.clone(),
                        before_cleanup: self.before_source_cleanup.lock().unwrap().clone(),
                    }) as Arc<dyn Send + Sync>;
                    (path, Some(guard))
                } else {
                    let guard = (address.path() == "/guarded")
                        .then(|| Arc::new(()) as Arc<dyn Send + Sync>);
                    (self.source.clone(), guard)
                };
                let etag = if address.path() == "/without-result-etag" {
                    None
                } else {
                    self.result_etag.lock().unwrap().clone()
                };
                let mut info = cached_object_info(address, 4, etag);
                info.etag_strength = self
                    .result_strength
                    .lock()
                    .unwrap()
                    .unwrap_or_else(|| *self.strength.lock().unwrap());
                if let Some((size, mtime)) = *self.result_size_mtime.lock().unwrap() {
                    info.size = Some(size);
                    info.mtime = Some(mtime);
                }
                if let Some(meta) = self.result_system_metadata.lock().unwrap().clone() {
                    info.system_metadata = Some(meta);
                }
                Ok(LocalDelegate { path, info, guard })
            }
        }

        #[async_trait::async_trait]
        impl Layer for InPlaceInner {
            fn name(&self) -> &str {
                "route-learning"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor(self.name(), LayerType::Backend, false)
            }

            async fn stat(
                &self,
                request: Request<StatRequest>,
                _: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                self.stats.fetch_add(1, Ordering::SeqCst);
                if let Some(error) = self.next_stat_error.lock().unwrap().take() {
                    return Err(Error::new(error, "stat failed"));
                }
                if !self.source.exists() {
                    return Err(Error::new(ErrorCode::Transient, "backing store offline"));
                }
                let mut info = cached_object_info(
                    request.input.address,
                    4,
                    self.stat_etag.lock().unwrap().clone(),
                );
                if request.input.options.versioned_address
                    && let Some(etag) = self.checkpoint_stat_etag.lock().unwrap().clone()
                {
                    let mut pin = info.address.clone();
                    pin.set_query(Some("&1"));
                    info.etag = Some(etag);
                    info.versioned_address = Some(pin);
                }
                if info.etag.is_some() {
                    info.etag_strength = *self.strength.lock().unwrap();
                }
                if let Some((size, mtime)) = *self.stat_size_mtime.lock().unwrap() {
                    info.size = Some(size);
                    info.mtime = Some(mtime);
                }
                if let Some(fields) = self.requested_stat_fields.lock().unwrap().as_mut() {
                    let requested = request.input.options.fields;
                    fields.push(requested);
                    assert!(!request.input.options.versioned_address);
                    if !requested.contains(InfoFields::ETAG) {
                        info.etag = None;
                        info.etag_strength = EtagStrength::Unspecified;
                    }
                    if !requested.contains(InfoFields::SIZE) {
                        info.size = None;
                    }
                    if !requested.contains(InfoFields::MTIME) {
                        info.mtime = None;
                    }
                }
                let pause = self.pause_stat.lock().unwrap().take();
                if let Some(pause) = pause {
                    pause.wait().await;
                    pause.wait().await;
                }
                Ok(info)
            }

            fn root_info_for_cached(&self, _: &Url, _: &Extensions) -> Option<Result<RootInfo>> {
                if self.force_async_root_info.load(Ordering::SeqCst)
                    || self.pause_root_query.lock().unwrap().is_some()
                {
                    None
                } else {
                    Some(self.root_info.lock().unwrap().clone())
                }
            }

            async fn watch_directory(
                &self,
                _: Request<WatchDirectoryRequest>,
                _: Option<CancellationToken>,
            ) -> Result<ChangeStream> {
                Ok(self
                    .next_watch
                    .lock()
                    .unwrap()
                    .take()
                    .unwrap_or_else(|| ChangeStream::from_stream(futures::stream::pending())))
            }

            async fn root_info_for(
                &self,
                url: &Url,
                _: &Extensions,
                cancel: Option<CancellationToken>,
            ) -> Result<RootInfo> {
                self.root_queries.fetch_add(1, Ordering::SeqCst);
                if let Some(code) = self.next_root_error.lock().unwrap().take() {
                    return Err(Error::new(code, "root_info_for failed"));
                }
                let started = self.pause_root_query.lock().unwrap().take();
                if let Some(started) = started {
                    let cancel = cancel.expect("route discovery must receive the caller's token");
                    started.send(cancel).unwrap();
                    // A backend can receive the token while its I/O is still blocked.
                    return std::future::pending().await;
                }
                tokio::task::yield_now().await;
                if let Some(table) = self.route_table.lock().unwrap().as_ref() {
                    return table
                        .iter()
                        .filter(|root| address::root_relative_suffix(url, root).is_some())
                        .max_by_key(|root| ovstorage_layer::node_rank(&root.root))
                        .cloned()
                        .ok_or_else(|| Error::new(ErrorCode::NoRoute, "no route"));
                }
                self.root_info.lock().unwrap().clone()
            }

            async fn list_address_roots(
                &self,
                _: &Extensions,
                _: Option<CancellationToken>,
            ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
                self.root_listings.fetch_add(1, Ordering::SeqCst);
                let Some(roots) = self.route_table.lock().unwrap().clone() else {
                    return Err(Error::new(ErrorCode::Unsupported, "no root table"));
                };
                let updates = self
                    .route_updates
                    .lock()
                    .unwrap()
                    .take()
                    .map(|stream| Box::pin(stream) as RootInfoUpdateStream);
                Ok((
                    RootInfoSnapshot {
                        roots,
                        updates: updates.is_some(),
                    },
                    updates,
                ))
            }

            async fn read(
                &self,
                request: Request<ReadRequest>,
                _: Option<CancellationToken>,
            ) -> Result<ReadResult> {
                *self.last_read.lock().unwrap() = Some(request.input.options.clone());
                self.reads.fetch_add(1, Ordering::SeqCst);
                self.read_options
                    .lock()
                    .unwrap()
                    .push(request.input.options.clone());
                let before = self.before_read.lock().unwrap().take();
                if let Some(before) = before {
                    before.wait().await;
                    before.wait().await;
                }
                let local = self.delegate(request.input.address)?;
                if local.info.address.path().ends_with("/stream") {
                    let body = bytes::Bytes::from(std::fs::read(local.path).unwrap());
                    let slots = self.stream_slots.lock().unwrap().clone();
                    let slot = match slots {
                        Some(slots) => Some(slots.acquire_owned().await.unwrap()),
                        None => None,
                    };
                    let stream = futures::StreamExt::map(futures::stream::iter([Ok(body)]), {
                        move |chunk| {
                            let _held = &slot;
                            chunk
                        }
                    });
                    Ok(ReadResult::Stream {
                        stream: Box::pin(stream),
                        info: local.info,
                    })
                } else if local.info.address.path().ends_with("/bytes") {
                    Ok(ReadResult::Bytes {
                        bytes: std::fs::read(&local.path).unwrap(),
                        info: local.info,
                    })
                } else {
                    Ok(ReadResult::LocalDelegate(local))
                }
            }

            async fn materialize(
                &self,
                request: Request<ReadRequest>,
                _: Option<CancellationToken>,
            ) -> Result<LocalDelegate> {
                *self.last_materialize.lock().unwrap() = Some(request.input.options.clone());
                self.materializes.fetch_add(1, Ordering::SeqCst);
                let before = self.before_materialize.lock().unwrap().take();
                if let Some(before) = before {
                    before.wait().await;
                    before.wait().await;
                }
                let mut local = self.delegate(request.input.address)?;
                let pause = self.pause_materialize.lock().unwrap().take();
                if let Some(pause) = pause {
                    let captured = self.source.with_extension("captured");
                    std::fs::copy(&local.path, &captured).unwrap();
                    local.path = captured;
                    pause.wait().await;
                    pause.wait().await;
                }
                Ok(local)
            }

            async fn write(
                &self,
                request: Request<WriteRequest>,
                _: Option<CancellationToken>,
            ) -> Result<WriteResult> {
                let before = self.before_write.lock().unwrap().take();
                if let Some(before) = before {
                    before.wait().await;
                    before.wait().await;
                }
                let bytes = match request.input.body {
                    Body::Bytes(bytes) => bytes,
                    Body::Stream(stream) => {
                        let mut out = Vec::new();
                        for chunk in stream {
                            out.extend_from_slice(&chunk?);
                        }
                        out
                    }
                    Body::LocalFile(_) => panic!("expected a buffered or streamed write"),
                };
                std::fs::write(&self.source, &bytes).unwrap();
                *self.stat_etag.lock().unwrap() = Some("v2".into());
                *self.result_etag.lock().unwrap() = Some("v2".into());
                Ok(WriteResult {
                    info: cached_object_info(
                        request.input.address,
                        bytes.len() as u64,
                        Some("v2".into()),
                    ),
                })
            }

            async fn write_stream(
                &self,
                request: Request<WriteRequest>,
                cancel: Option<CancellationToken>,
            ) -> Result<WriteResult> {
                self.write(request, cancel).await
            }

            async fn delete(
                &self,
                _: Request<DeleteRequest>,
                _: Option<CancellationToken>,
            ) -> Result<()> {
                std::fs::remove_file(&self.source).unwrap();
                Err(Error::new(ErrorCode::Transient, "delete response lost"))
            }
        }

        fn open_observed_cache() -> (
            Arc<AvailabilityCache>,
            Arc<CountingObserver>,
            tempfile::TempDir,
        ) {
            let dir = tempfile::tempdir().unwrap();
            let observer = Arc::new(CountingObserver::default());
            let cache = Cache::open_with_options(
                CacheConfig {
                    cache_root: dir.path().join("cache"),
                },
                CacheOptions {
                    observer: Some(observer.clone()),
                    ..Default::default()
                },
            )
            .unwrap();
            (
                AvailabilityCache::from_cache(Arc::new(cache)),
                observer,
                dir,
            )
        }

        fn test_root() -> RootInfo {
            RootInfo {
                root: Url::parse("test:///").unwrap(),
                services: Vec::new(),
                services_refreshed_at_unix_nanos: 0,
                reads_in_place: false,
                case_insensitive: false,
                display_name: None,
                layer_kind: "route-learning".into(),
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

        #[tokio::test]
        async fn a_fill_through_the_layer_creates_no_key_lock_file() {
            let (_dir, wrapper, _, _) = setup_with_root(EtagStrength::Strong, test_root());
            let req = request("test:///scene/item");
            let key = content_cache_key(&wrapper.partition, &req.input.address, "v1");
            wrapper.read(req, None).await.unwrap();
            assert!(wrapper.cache.entry(&key).unwrap().is_some());
            let locks = wrapper.cache.status().unwrap().state_dir.join("locks");
            let mut registered = false;
            for item in std::fs::read_dir(locks).unwrap() {
                let path = item.unwrap().path();
                let ext = path.extension().unwrap();
                assert_ne!(ext, "lock");
                registered |= ext == "tracked-lock";
            }
            assert!(registered);
        }

        fn setup_with_root(
            strength: EtagStrength,
            root_info: RootInfo,
        ) -> (
            tempfile::TempDir,
            ByteCacheWrapper,
            Arc<InPlaceInner>,
            Arc<CountingObserver>,
        ) {
            let (cache, observer, dir) = open_observed_cache();
            let source = dir.path().join("body");
            std::fs::write(&source, b"body").unwrap();
            let inner = Arc::new(InPlaceInner {
                source,
                strength: Mutex::new(strength),
                stat_etag: Mutex::new(Some("v1".into())),
                requested_stat_fields: Mutex::default(),
                checkpoint_stat_etag: Mutex::default(),
                last_read: Mutex::default(),
                last_materialize: Mutex::default(),
                next_stat_error: Mutex::default(),
                next_watch: Mutex::default(),
                result_etag: Mutex::new(Some("v1".into())),
                result_strength: Mutex::default(),
                stat_size_mtime: Mutex::default(),
                result_size_mtime: Mutex::default(),
                result_system_metadata: Mutex::default(),
                force_async_root_info: std::sync::atomic::AtomicBool::new(false),
                next_root_error: Mutex::default(),
                root_info: Mutex::new(Ok(root_info)),
                route_table: Mutex::default(),
                route_updates: Mutex::default(),
                root_listings: AtomicUsize::default(),
                root_queries: AtomicUsize::default(),
                pause_root_query: Mutex::default(),
                stats: AtomicUsize::default(),
                reads: AtomicUsize::default(),
                materializes: AtomicUsize::default(),
                pause_stat: Mutex::default(),
                before_materialize: Mutex::default(),
                before_read: Mutex::default(),
                before_write: Mutex::default(),
                pause_materialize: Mutex::default(),
                before_source_cleanup: Mutex::default(),
                stream_slots: Mutex::default(),
                read_options: Mutex::default(),
            });
            let mut wrapper = wrapper_with_inner(cache, inner.clone());
            wrapper.watch_state = CacheWatchState::new(true);
            (dir, wrapper, inner, observer)
        }

        fn request(url: &str) -> Request<ReadRequest> {
            let mut request = Request::new(ReadRequest {
                address: Url::parse(url).unwrap(),
                options: ReadOptions::default(),
            });
            request
                .extensions
                .insert(READ_TO_BYTES_EXTENSION, Vec::new());
            request
        }

        fn stat_while_held(operation: &str) {
            use sha2::{Digest, Sha256};
            use std::sync::mpsc;
            use std::time::Duration;

            let (_dir, mut wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper.warm_delegates = operation.starts_with("warm");
            let wrapper = Arc::new(wrapper);
            let (entered, wait_for_entry) = mpsc::channel();
            let (release, wait_for_release) = mpsc::channel();
            let gate = Mutex::new(Some((entered, wait_for_release)));
            let body_hash = format!("{:x}", Sha256::digest(b"body"));
            let held_key = body_hash.clone();
            let held = Arc::new(move |key: &str| {
                if (key == body_hash || key.ends_with(PROVISIONAL_WRITE_ETAG))
                    && let Some((entered, wait)) = gate.lock().unwrap().take()
                {
                    let _ = entered.send(());
                    let _ = wait.recv();
                }
            });
            let source_cleanup = operation.ends_with("source_cleanup");
            if source_cleanup {
                *inner.before_source_cleanup.lock().unwrap() =
                    Some(Arc::new(move || held(&held_key)));
            } else if operation == "write" {
                wrapper.cache.set_staging_write_seam(held);
            } else {
                wrapper.cache.set_publish_commit_seam(held);
            }

            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(1)
                .enable_all()
                .build()
                .unwrap();
            let deadline = Duration::from_secs(3);
            let operation = operation.to_owned();
            let fill = runtime.spawn({
                let wrapper = Arc::clone(&wrapper);
                let inner = Arc::clone(&inner);
                async move {
                    let mut read = request(if source_cleanup {
                        "test:///cold/staged"
                    } else {
                        "test:///cold"
                    });
                    let address = read.input.address.clone();
                    let content_key = wrapper.cache_key(&address, "v1");
                    match operation.as_str() {
                        "materialize" | "materialize_source_cleanup" => {
                            let local = wrapper.materialize(read, None).await.unwrap();
                            let expected = wrapper
                                .cache
                                .entry(&content_key)
                                .unwrap()
                                .expect("materialize must publish into the CAS")
                                .path;
                            assert_eq!(local.path, expected);
                            assert_ne!(local.path, inner.source);
                            assert_ne!(local.path, inner.source.with_extension("staged"));
                            assert!(local.guard.is_some());
                        }
                        "warm" | "warm_source_cleanup" => {
                            read.extensions = Extensions::default();
                            let ReadResult::LocalDelegate(local) =
                                wrapper.read(read, None).await.unwrap()
                            else {
                                panic!("warming must return a delegate");
                            };
                            let expected = wrapper
                                .cache
                                .entry(&content_key)
                                .unwrap()
                                .expect("warming must publish into the CAS")
                                .path;
                            assert_eq!(local.path, expected);
                            assert_ne!(local.path, inner.source);
                            assert_ne!(local.path, inner.source.with_extension("staged"));
                            assert!(local.guard.is_some());
                        }
                        "read" => {
                            let ReadResult::Bytes { bytes, .. } =
                                wrapper.read(read, None).await.unwrap()
                            else {
                                panic!("expected a buffered read");
                            };
                            assert_eq!(bytes, b"body");
                        }
                        "write" => {
                            wrapper
                                .write(
                                    Request::new(WriteRequest {
                                        address: read.input.address,
                                        options: WriteOptions::default(),
                                        body: Body::Bytes(b"body".to_vec()),
                                    }),
                                    None,
                                )
                                .await
                                .unwrap();
                        }
                        _ => unreachable!(),
                    }
                }
            });
            // Drive the deadline outside Tokio: its timer driver may share
            // the worker a regression stalls. Release the seam before any
            // assertions so runtime shutdown can always join the fill.
            if let Err(error) = wait_for_entry.recv_timeout(deadline) {
                drop(release);
                panic!("fill did not reach the seam: {error}");
            }
            let (complete, wait_for_stat) = mpsc::channel();
            runtime.spawn(async move {
                let result = wrapper
                    .stat(
                        Request::new(StatRequest {
                            address: Url::parse("test:///other").unwrap(),
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await;
                let _ = complete.send(result);
            });
            let result = wait_for_stat.recv_timeout(deadline);
            release.send(()).unwrap();
            result
                .expect("stat was stalled by the fill on the only worker")
                .unwrap();
            runtime.block_on(fill).unwrap();
        }

        #[test]
        fn stat_completes_while_materialize_publishes() {
            stat_while_held("materialize");
        }

        #[test]
        fn stat_completes_while_delegate_warm_publishes() {
            stat_while_held("warm");
        }

        #[test]
        fn stat_completes_while_materialize_releases_its_source() {
            stat_while_held("materialize_source_cleanup");
        }

        #[test]
        fn stat_completes_while_delegate_warm_releases_its_source() {
            stat_while_held("warm_source_cleanup");
        }

        #[test]
        fn stat_completes_while_buffered_fill_publishes() {
            stat_while_held("read");
        }

        #[test]
        fn stat_completes_while_buffered_write_is_staging() {
            stat_while_held("write");
        }

        /// Drop a cold caller whose whole-object fill is held inside its
        /// admitted blocking job, then check the job still commits the body
        /// and nominates its directory. `operation` selects the buffered
        /// read, `materialize`, or a delegate warm.
        fn dropping_an_admitted_fill_still_registers_its_scope(operation: &str) {
            use sha2::{Digest, Sha256};
            use std::sync::mpsc;
            use std::time::Duration;

            const WAIT: Duration = Duration::from_secs(10);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (_dir, mut wrapper, inner, _) =
                    setup_with_root(EtagStrength::Strong, test_root());
                wrapper.warm_delegates = operation == "warm";
                // Learn only the route, not a cached address. The first read
                // skips the validator stat and has no entry-time registration.
                wrapper
                    .route_validators
                    .record(test_root(), RouteValidator::Strong);
                let mut read_request = request(if operation == "read" {
                    "test:///cold/object"
                } else {
                    "test:///cold/staged"
                });
                if operation == "warm" {
                    read_request.extensions = Extensions::default();
                }
                let address = read_request.input.address.clone();
                let scope = Url::parse("test:///cold/").unwrap();
                let content_key = wrapper.cache_key(&address, "v1");
                assert!(wrapper.skips_validator_stat(&address));

                let (entered, wait_for_entry) = tokio::sync::oneshot::channel();
                let (release, wait_for_release) = mpsc::channel();
                let gate = Mutex::new(Some((entered, wait_for_release)));
                let body_hash = format!("{:x}", Sha256::digest(b"body"));
                wrapper.cache.set_publish_commit_seam(Arc::new(move |key| {
                    if key == body_hash
                        && let Some((entered, wait)) = gate.lock().unwrap().take()
                    {
                        entered.send(()).unwrap();
                        wait.recv_timeout(WAIT).expect("release the admitted put");
                    }
                }));

                let mut fill: std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>> =
                    match operation {
                        "materialize" => {
                            let fill = wrapper.materialize(read_request, None);
                            Box::pin(async move {
                                panic!("materialize finished before release: {:?}", fill.await)
                            })
                        }
                        "read" | "warm" => {
                            let fill = wrapper.read(read_request, None);
                            Box::pin(async move {
                                panic!("read finished before release: {:?}", fill.await)
                            })
                        }
                        _ => unreachable!(),
                    };
                tokio::time::timeout(WAIT, async {
                    tokio::select! {
                        entered = wait_for_entry => entered.expect("put reached publish seam"),
                        () = &mut fill => {}
                    }
                })
                .await
                .expect("put must enter the blocking pool");
                assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
                assert!(!wrapper.watch_state.has_candidate_scope(&scope));
                drop(fill);
                if operation != "read" {
                    assert!(
                        inner.source.with_extension("staged").exists(),
                        "the admitted spool must retain its source pin after the caller drops"
                    );
                }
                release.send(()).unwrap();

                // On this runtime's sole blocking worker the lookup runs only
                // after the abandoned put and availability cleanup finish. Do not
                // issue a Layer read/stat that could register the scope itself.
                let entry = tokio::time::timeout(WAIT, wrapper.cache.get_entry_async(&content_key))
                    .await
                    .expect("admitted put must finish")
                    .unwrap()
                    .expect("admitted put must keep its committed body");
                assert_eq!(entry.bytes, b"body");
                blocking::run(|_| ()).await.unwrap();
                assert!(!inner.source.with_extension("staged").exists());
                assert!(
                    wrapper.watch_state.has_candidate_scope(&scope),
                    "the committed body must nominate its directory even without a waiting {operation}"
                );
            });
        }

        #[test]
        fn an_admitted_spool_owns_the_source_pin_until_it_finishes() {
            use sha2::{Digest, Sha256};
            use std::sync::mpsc;
            use std::time::Duration;

            const WAIT: Duration = Duration::from_secs(10);
            let runtime = tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
                let address = Url::parse("test:///cold/staged").unwrap();
                let mut local = inner.delegate(address.clone()).unwrap();
                let proof = ProvenValidator::whole(&local.info).unwrap();
                let content_key = wrapper.cache_key(&address, proof.etag());
                let (entered, wait_for_entry) = tokio::sync::oneshot::channel();
                let (release, wait_for_release) = mpsc::channel();
                let gate = Mutex::new(Some((entered, wait_for_release)));
                let body_hash = format!("{:x}", Sha256::digest(b"body"));
                wrapper.cache.set_publish_commit_seam(Arc::new(move |key| {
                    if key == body_hash
                        && let Some((entered, wait)) = gate.lock().unwrap().take()
                    {
                        entered.send(()).unwrap();
                        wait.recv_timeout(WAIT).expect("release the admitted spool");
                    }
                }));
                let mut spool =
                    Box::pin(wrapper.spool_delegate(&address, &proof, &mut local, None));
                tokio::time::timeout(WAIT, async {
                    tokio::select! {
                        entered = wait_for_entry => entered.expect("spool reached publish seam"),
                        _ = &mut spool => panic!("spool finished before release"),
                    }
                })
                .await
                .expect("spool must enter the blocking pool");
                drop(spool);
                let pin = Arc::downgrade(local.guard.as_ref().unwrap());
                drop(local);
                // Observe the pin itself, not deletion queued behind the held spool.
                let retained = pin.upgrade().is_some();
                release.send(()).unwrap();
                let entry = wrapper
                    .cache
                    .get_entry_async(&content_key)
                    .await
                    .unwrap()
                    .unwrap();
                blocking::run(|_| ()).await.unwrap();
                assert!(retained, "an admitted spool must own its source pin");
                assert!(pin.upgrade().is_none());
                assert_eq!(entry.bytes, b"body");
                assert!(!inner.source.with_extension("staged").exists());
            });
        }

        #[test]
        fn dropping_an_admitted_buffered_fill_still_registers_its_scope() {
            dropping_an_admitted_fill_still_registers_its_scope("read");
        }

        #[test]
        fn dropping_an_admitted_materialize_spool_still_registers_its_scope() {
            dropping_an_admitted_fill_still_registers_its_scope("materialize");
        }

        #[test]
        fn dropping_an_admitted_delegate_warm_still_registers_its_scope() {
            dropping_an_admitted_fill_still_registers_its_scope("warm");
        }

        #[tokio::test]
        async fn torn_availability_blobs_miss_and_allow_a_new_fill() {
            for zero_filled in [false, true] {
                let (_dir, mut wrapper, inner, _) =
                    setup_with_root(EtagStrength::Strong, test_root());
                wrapper.lost_backing_fallback = true;
                let read = request("test:///object");
                let address = &read.input.address;
                // Leave v1 in the cache but damage the pointer that would
                // serve it during an outage. Keep the original CAS digest in
                // SQLite (a same-size zeroed file must not become the fence).
                let local = wrapper.materialize(read.clone(), None).await.unwrap();
                drop(local);
                let key = availability_index_key(&wrapper.partition, address);
                let row = wrapper.cache.entry(&key).unwrap().unwrap();
                let damaged = if zero_filled {
                    vec![0; row.size as usize]
                } else {
                    Vec::new()
                };
                let mut permissions = std::fs::metadata(&row.path).unwrap().permissions();
                #[cfg(unix)]
                std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o600);
                #[cfg(not(unix))]
                permissions.set_readonly(false);
                std::fs::set_permissions(&row.path, permissions).unwrap();
                std::fs::write(&row.path, &damaged).unwrap();
                assert!(parse_avail(&damaged).is_none());
                std::fs::remove_file(&inner.source).unwrap();
                assert_eq!(
                    wrapper
                        .materialize(read.clone(), None)
                        .await
                        .unwrap_err()
                        .code(),
                    ErrorCode::Transient
                );
                assert!(
                    wrapper.cache.entry(&key).unwrap().is_none(),
                    "the bad pointer must not strand the CAS fence"
                );

                std::fs::write(&inner.source, b"new!").unwrap();
                *inner.stat_etag.lock().unwrap() = Some("v2".into());
                *inner.result_etag.lock().unwrap() = Some("v2".into());
                let local = wrapper.materialize(read.clone(), None).await.unwrap();
                assert_eq!(std::fs::read(local.path).unwrap(), b"new!");
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some("v2")
                );
                std::fs::remove_file(&inner.source).unwrap();
                let local = wrapper.materialize(read, None).await.unwrap();
                assert_eq!(std::fs::read(local.path).unwrap(), b"new!");
            }
        }

        #[tokio::test]
        async fn an_in_place_route_materializes_without_stat_or_cache_reads() {
            const FILES: usize = 3_000;
            let (_dir, wrapper, inner, observer) = setup_with_root(
                EtagStrength::Weak,
                RootInfo {
                    reads_in_place: true,
                    ..test_root()
                },
            );
            for index in 0..FILES {
                let local = wrapper
                    .materialize(request(&format!("test:///scene/{index}")), None)
                    .await
                    .unwrap();
                assert_eq!(local.path, inner.source);
                assert!(local.guard.is_none());
            }
            assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
            assert_eq!(observer.0.load(Ordering::SeqCst), 0);

            for index in 0..FILES {
                let local = wrapper
                    .materialize(request(&format!("test:///scene/{index}")), None)
                    .await
                    .unwrap();
                assert_eq!(local.path, inner.source);
                assert!(local.guard.is_none());
            }
            assert_eq!(inner.materializes.load(Ordering::SeqCst), FILES * 2);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 0);
            assert_eq!(observer.0.load(Ordering::SeqCst), 0);
            assert_eq!(wrapper.cache.status().unwrap().entries, 0);
        }

        #[tokio::test]
        async fn local_routes_bypass_from_first_read_regardless_of_validator_or_request_shape() {
            let logs = ovstorage_test_log::ThreadLogs::start();
            for strength in [
                EtagStrength::Strong,
                EtagStrength::Weak,
                EtagStrength::Unspecified,
            ] {
                let (_dir, wrapper, inner, observer) = setup_with_root(
                    strength,
                    RootInfo {
                        reads_in_place: true,
                        ..test_root()
                    },
                );
                for index in 0..12 {
                    let mut object = request(&format!("test:///scene/{index}"));
                    if index % 3 == 0 {
                        object.input.options.if_match = Some("v1".into());
                    }
                    if index % 3 == 1 {
                        object.input.options.range = Some(ByteRange {
                            start: 0,
                            end_inclusive: Some(1),
                        });
                    }
                    if index % 3 == 2 {
                        *inner.stat_etag.lock().unwrap() = None;
                        *inner.result_etag.lock().unwrap() = None;
                    }
                    let ReadResult::LocalDelegate(local) =
                        wrapper.read(object.clone(), None).await.unwrap()
                    else {
                        panic!("in-place read must preserve the source delegate");
                    };
                    let options = object.input.options.clone();
                    assert_eq!(*inner.last_read.lock().unwrap(), Some(options.clone()));
                    assert_eq!(local.path, inner.source);
                    assert!(local.guard.is_none());
                    assert_eq!(
                        wrapper.materialize(object, None).await.unwrap().path,
                        inner.source
                    );
                    assert_eq!(*inner.last_materialize.lock().unwrap(), Some(options));
                }
                assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
                assert_eq!(observer.0.load(Ordering::SeqCst), 0);
                assert_eq!(wrapper.cache.status().unwrap().entries, 0);
                assert!(
                    !wrapper
                        .watch_state
                        .has_candidate_scope(&Url::parse("test:///scene/").unwrap())
                );
            }
            // A bypassed read is not a skipped fill, so it reports no reason at any level,
            // although the results above carry no usable validator.
            assert!(logs.events_with("reason").is_empty());
        }

        #[tokio::test]
        async fn a_flagged_stat_cannot_make_a_default_read_serve_the_checkpoints_bytes() {
            let (_dir, base, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let metadata = crate::MetadataCacheWrapperFactory::default()
                .create_wrapper("metadata-cache", &LayerConfig::new(), inner.clone(), None)
                .await
                .unwrap();
            let reader = wrapper_with_inner(base.cache.clone(), metadata.clone());
            let object = request("test:///object");
            let address = &object.input.address;
            let ReadResult::Bytes { bytes, .. } = reader.read(object.clone(), None).await.unwrap()
            else {
                panic!("expected buffered bytes for the initial head");
            };
            assert_eq!(bytes, b"body");
            let checkpoint_key = reader.cache_key(address, "v1");
            assert_eq!(
                reader
                    .cache
                    .get_entry(&checkpoint_key)
                    .unwrap()
                    .unwrap()
                    .bytes,
                b"body"
            );

            // Move the head out of band and model expiry of the metadata row.
            inner
                .write(
                    Request::new(WriteRequest {
                        address: address.clone(),
                        body: Body::Bytes(b"next".to_vec()),
                        options: WriteOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            metadata.invalidate_cached_metadata_subtree(&Url::parse("test:///").unwrap());
            *inner.checkpoint_stat_etag.lock().unwrap() = Some("v1".into());
            let flagged = Request::new(StatRequest {
                address: address.clone(),
                options: StatOptions {
                    versioned_address: true,
                    fields: InfoFields::ETAG | InfoFields::SIZE | InfoFields::MTIME,
                },
            });
            let checkpoint = metadata.stat(flagged, None).await.unwrap();
            assert_eq!(checkpoint.etag.as_deref(), Some("v1"));
            assert_eq!(
                checkpoint.versioned_address,
                Some(Url::parse("test:///object?&1").unwrap())
            );

            // If the flagged row answers lookup_etag's unflagged stat, v1 selects
            // the checkpoint bytes still cached under (address, "v1").
            let stats = inner.stats.load(Ordering::SeqCst);
            let ReadResult::Bytes { bytes, info } = reader.read(object, None).await.unwrap() else {
                panic!("expected buffered bytes for the current head");
            };
            assert_eq!(bytes, b"next");
            assert_eq!(info.etag.as_deref(), Some("v2"));
            assert_eq!(inner.stats.load(Ordering::SeqCst), stats + 1);
        }

        #[tokio::test]
        async fn local_route_resolution_does_not_inherit_a_previous_address_or_touch_existing_rows()
        {
            let (_dir, wrapper, inner, observer) = setup_with_root(
                EtagStrength::Weak,
                RootInfo {
                    reads_in_place: true,
                    ..test_root()
                },
            );
            let object = request("test:///obj");
            seed_fallback(&wrapper.cache, &object.input.address, "old").await;
            let before = observer.0.load(Ordering::SeqCst);
            wrapper.read(object.clone(), None).await.unwrap();
            wrapper.materialize(object.clone(), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
            assert_eq!(observer.0.load(Ordering::SeqCst), before);
            assert_eq!(
                wrapper
                    .last_known_validator(&object.input.address)
                    .await
                    .as_deref(),
                Some("old")
            );
            // A nested/changed owner must answer for itself, not inherit a cached root bit.
            inner
                .root_info
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .reads_in_place = false;
            wrapper.read(object.clone(), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert!(
                wrapper
                    .last_known_validator(&object.input.address)
                    .await
                    .unwrap()
                    .starts_with("\0W")
            );
            *inner.root_info.lock().unwrap() =
                Err(Error::new(ErrorCode::Unsupported, "unknown route"));
            wrapper.read(request("test:///other"), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        }

        async fn read_body(wrapper: &ByteCacheWrapper, object: Request<ReadRequest>) -> ObjectInfo {
            match wrapper.read(object, None).await.unwrap() {
                ReadResult::Bytes { bytes, info } => {
                    assert_eq!(bytes, b"body");
                    info
                }
                ReadResult::Stream { stream, info } => {
                    assert_eq!(buffer_read_stream(stream, None).await.unwrap(), b"body");
                    info
                }
                ReadResult::LocalDelegate(local) => {
                    assert_eq!(std::fs::read(&local.path).unwrap(), b"body");
                    local.info
                }
                ReadResult::Redirect(_) => panic!("redirect must have been followed"),
            }
        }

        #[tokio::test]
        async fn validator_probes_request_etag_size_and_mtime() {
            for implicit in [false, true] {
                for materialize in [false, true] {
                    let (_dir, wrapper, inner, _) =
                        setup_with_root(EtagStrength::Weak, test_root());
                    *inner.requested_stat_fields.lock().unwrap() = Some(Vec::new());
                    if implicit {
                        *inner.stat_etag.lock().unwrap() = None;
                        *inner.result_etag.lock().unwrap() = None;
                        let mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(123);
                        *inner.stat_size_mtime.lock().unwrap() = Some((4, mtime));
                        *inner.result_size_mtime.lock().unwrap() = Some((4, mtime));
                    }
                    let object = request("test:///requested-fields");
                    for _ in 0..2 {
                        if materialize {
                            let local = wrapper.materialize(object.clone(), None).await.unwrap();
                            assert_eq!(std::fs::read(local.path).unwrap(), b"body");
                        } else {
                            read_body(&wrapper, object.clone()).await;
                        }
                    }
                    assert_eq!(
                        inner.reads.load(Ordering::SeqCst)
                            + inner.materializes.load(Ordering::SeqCst),
                        1,
                        "the second access must hit even when plain stat omits validator fields"
                    );
                    assert_eq!(
                        inner.requested_stat_fields.lock().unwrap().as_deref(),
                        Some(
                            [InfoFields::ETAG | InfoFields::SIZE | InfoFields::MTIME; 2].as_slice()
                        )
                    );
                }
            }
        }

        #[tokio::test]
        async fn weak_whole_reads_and_materialize_fill_and_hit_but_ranges_and_pins_require_strong()
        {
            for path in ["bytes", "delegate", "stream", "materialize"] {
                let (_dir, mut wrapper, inner, _) =
                    setup_with_root(EtagStrength::Weak, test_root());
                let mut object = request(&format!("test:///{path}"));
                if path == "stream" {
                    object.extensions = Extensions::new();
                }
                for _ in 0..2 {
                    let info = if path == "materialize" {
                        let local = wrapper.materialize(object.clone(), None).await.unwrap();
                        assert_ne!(local.path, inner.source);
                        assert!(local.guard.is_some());
                        local.info
                    } else {
                        read_body(&wrapper, object.clone()).await
                    };
                    assert_eq!(info.etag.as_deref(), Some("v1"));
                    assert_eq!(info.etag_strength, EtagStrength::Weak);
                }
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst) + inner.materializes.load(Ordering::SeqCst),
                    1
                );
                for fill in [None, Some(1024)] {
                    wrapper.range_fill = fill;
                    let mut ranged = object.clone();
                    ranged.input.options.range = Some(ByteRange {
                        start: 0,
                        end_inclusive: Some(1),
                    });
                    wrapper.read(ranged, None).await.unwrap();
                }
                let reads = inner.reads.load(Ordering::SeqCst);
                let mut pinned = object.clone();
                pinned.input.options.if_match = Some("v1".into());
                wrapper.read(pinned, None).await.unwrap();
                assert_eq!(inner.reads.load(Ordering::SeqCst), reads + 1);
                assert_eq!(reads, if path == "materialize" { 2 } else { 3 });
                *inner.strength.lock().unwrap() = EtagStrength::Strong;
                // Same opaque etag at a different strength cannot select the weak body.
                read_body(&wrapper, object.clone()).await;
                assert_eq!(inner.reads.load(Ordering::SeqCst), reads + 2);
            }
        }

        #[tokio::test]
        async fn nucleus_shaped_size_and_second_mtime_fill_and_hit_and_detect_changes() {
            for unspecified in [false, true] {
                for materialize in [false, true] {
                    let (_dir, wrapper, inner, _) =
                        setup_with_root(EtagStrength::Unspecified, test_root());
                    *inner.stat_etag.lock().unwrap() = unspecified.then(|| "untrusted-stat".into());
                    *inner.result_etag.lock().unwrap() =
                        unspecified.then(|| "untrusted-result".into());
                    let time =
                        std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                    *inner.stat_size_mtime.lock().unwrap() =
                        Some((4, time + std::time::Duration::from_millis(789)));
                    *inner.result_size_mtime.lock().unwrap() = Some((4, time));
                    let object = request("test:///NVIDIA/asset");
                    if unspecified {
                        for _ in 0..2 {
                            let info = if materialize {
                                let local =
                                    wrapper.materialize(object.clone(), None).await.unwrap();
                                assert_eq!(local.path, inner.source);
                                local.info
                            } else {
                                read_body(&wrapper, object.clone()).await
                            };
                            assert_eq!(info.etag.as_deref(), Some("untrusted-result"));
                            assert_eq!(info.etag_strength, EtagStrength::Unspecified);
                        }
                        assert_eq!(
                            inner.reads.load(Ordering::SeqCst)
                                + inner.materializes.load(Ordering::SeqCst),
                            2
                        );
                        assert!(
                            wrapper
                                .last_known_validator(&object.input.address)
                                .await
                                .is_none()
                        );
                        continue;
                    }
                    for expected_fetches in [1, 1, 2, 3] {
                        if materialize {
                            let local = wrapper.materialize(object.clone(), None).await.unwrap();
                            assert_ne!(local.path, inner.source);
                            assert_eq!(local.info.etag_strength, EtagStrength::Unspecified);
                        } else {
                            let info = read_body(&wrapper, object.clone()).await;
                            assert_eq!(info.etag_strength, EtagStrength::Unspecified);
                            assert!(!info.etag.as_deref().is_some_and(|e| e.starts_with('\0')));
                        }
                        let fetches = inner.reads.load(Ordering::SeqCst)
                            + inner.materializes.load(Ordering::SeqCst);
                        assert_eq!(fetches, expected_fetches);
                        if expected_fetches == 1 && inner.stats.load(Ordering::SeqCst) == 2 {
                            // A changed size alone must miss, despite identical seconds.
                            *inner.stat_size_mtime.lock().unwrap() = Some((5, time));
                        } else if expected_fetches == 2 {
                            *inner.stat_size_mtime.lock().unwrap() =
                                Some((4, time + std::time::Duration::from_secs(1)));
                        }
                    }
                    // The stale redirected response is stored under its own time and size,
                    // not the newer stat, so the next access must fetch again.
                    read_body(&wrapper, object).await;
                    assert_eq!(
                        inner.reads.load(Ordering::SeqCst)
                            + inner.materializes.load(Ordering::SeqCst),
                        4
                    );
                }
            }
        }

        #[tokio::test]
        async fn weak_and_implicit_outage_fallbacks_keep_their_strength_and_cold_route_validation()
        {
            for implicit in [false, true] {
                let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
                let object = request("test:///object");
                if implicit {
                    *inner.stat_etag.lock().unwrap() = None;
                    *inner.result_etag.lock().unwrap() = None;
                    let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(10);
                    *inner.stat_size_mtime.lock().unwrap() = Some((4, time));
                    *inner.result_size_mtime.lock().unwrap() = Some((4, time));
                }
                read_body(&wrapper, object.clone()).await;
                *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                let info = read_body(&wrapper, object.clone()).await;
                assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
                assert_eq!(
                    info.etag_strength,
                    if implicit {
                        EtagStrength::Unspecified
                    } else {
                        EtagStrength::Weak
                    }
                );
                assert_eq!(
                    info.etag.as_deref(),
                    if implicit { None } else { Some("v1") }
                );
                let cold = request("test:///sibling");
                assert!(!wrapper.skips_validator_stat(&cold.input.address));
                if implicit {
                    inner.stat_size_mtime.lock().unwrap().as_mut().unwrap().1 +=
                        std::time::Duration::from_millis(999);
                    read_body(&wrapper, object.clone()).await;
                    assert_eq!(
                        inner.reads.load(Ordering::SeqCst),
                        1,
                        "sub-second mtime differences match"
                    );
                }
                // A weak-looking internal key is not an If-Match token.
                let mut pinned = object.clone();
                pinned.input.options.if_match =
                    wrapper.last_known_validator(&object.input.address).await;
                wrapper.read(pinned, None).await.unwrap();
                assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            }
        }

        /// An implicit result's declared `info.size` names the validator it
        /// publishes under. A body whose length disagrees with that size must
        /// be served unchanged and publish nothing, so a second access
        /// refetches. A matching size must fill and hit.
        #[tokio::test]
        async fn implicit_results_whose_length_disagrees_with_their_size_publish_nothing() {
            let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            // The published key is the typed predicate's own output for the
            // declared size and mtime, so the expectation cannot drift from it.
            let expected_key = |size: u64| {
                let mut info =
                    cached_object_info(Url::parse("test:///object").unwrap(), size, None);
                info.etag_strength = EtagStrength::Unspecified;
                info.mtime = Some(time);
                ProvenValidator::whole(&info).map(|proof| proof.etag().to_owned())
            };
            for (declared, publishes) in [(3, false), (5, false), (4, true)] {
                // `delegate` warms (`warm_delegates`), `local_bytes` takes the
                // `read_bytes` arm over an unwarmed delegate. `stream_tee` is a
                // streamed read without `read_bytes`, which the stream tee fills
                // at clean EOF. The rest return the backend's own result shape.
                for path in [
                    "delegate",
                    "local_bytes",
                    "bytes",
                    "stream",
                    "stream_tee",
                    "materialize",
                ] {
                    let (_dir, mut wrapper, inner, _) =
                        setup_with_root(EtagStrength::Unspecified, test_root());
                    wrapper.warm_delegates = path == "delegate";
                    // Etag None on both paths: the size+mtime key is the validator.
                    *inner.stat_etag.lock().unwrap() = None;
                    *inner.result_etag.lock().unwrap() = None;
                    *inner.stat_size_mtime.lock().unwrap() = Some((declared, time));
                    *inner.result_size_mtime.lock().unwrap() = Some((declared, time));
                    let fake_path = if path == "stream_tee" { "stream" } else { path };
                    let mut object = request(&format!("test:///{fake_path}"));
                    if matches!(path, "delegate" | "stream_tee") {
                        object.extensions = Extensions::new();
                    }
                    let info = if path == "materialize" {
                        let local = wrapper.materialize(object.clone(), None).await.unwrap();
                        assert_eq!(std::fs::read(&local.path).unwrap(), b"body");
                        // A mismatch returns the backend's own staged path, not a
                        // CAS copy. A match may return the CAS copy.
                        if !publishes {
                            assert_eq!(local.path, inner.source, "materialize returns the source");
                        }
                        local.info
                    } else if path == "delegate" {
                        let ReadResult::LocalDelegate(local) =
                            wrapper.read(object.clone(), None).await.unwrap()
                        else {
                            panic!("unbuffered delegate read must return LocalDelegate");
                        };
                        assert_eq!(std::fs::read(&local.path).unwrap(), b"body");
                        if publishes {
                            assert_ne!(
                                local.path, inner.source,
                                "warmed delegate returns a CAS path"
                            );
                            assert!(local.guard.is_some(), "warmed delegate carries a lease");
                        } else {
                            assert_eq!(
                                local.path, inner.source,
                                "mismatched delegate returns the source"
                            );
                            assert!(
                                local.guard.is_none(),
                                "mismatched delegate carries no cache lease"
                            );
                        }
                        local.info
                    } else {
                        read_body(&wrapper, object.clone()).await
                    };
                    assert_eq!(
                        info.size,
                        Some(declared),
                        "{path} reports its declared size"
                    );
                    let expected = if publishes {
                        expected_key(declared)
                    } else {
                        None
                    };
                    assert_eq!(
                        wrapper.last_known_validator(&object.input.address).await,
                        expected,
                        "{path} with declared size {declared}"
                    );
                    let before = inner.reads.load(Ordering::SeqCst)
                        + inner.materializes.load(Ordering::SeqCst);
                    if path == "materialize" {
                        wrapper.materialize(object.clone(), None).await.unwrap();
                    } else {
                        read_body(&wrapper, object.clone()).await;
                    }
                    let after = inner.reads.load(Ordering::SeqCst)
                        + inner.materializes.load(Ordering::SeqCst);
                    assert_eq!(
                        after - before,
                        if publishes { 0 } else { 1 },
                        "{path} with declared size {declared} refetches only when unpublished"
                    );
                }
            }
        }

        /// A mismatched implicit result supersedes the validator a prior read
        /// published, so the row must clear rather than keep naming it. The
        /// body still reaches the caller unchanged.
        #[tokio::test]
        async fn a_mismatched_implicit_result_clears_the_superseded_row() {
            for path in ["bytes", "stream", "local_bytes"] {
                let (_dir, wrapper, inner, _) =
                    setup_with_root(EtagStrength::Unspecified, test_root());
                let object = request(&format!("test:///{path}"));
                let time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                *inner.stat_etag.lock().unwrap() = None;
                *inner.result_etag.lock().unwrap() = None;
                *inner.stat_size_mtime.lock().unwrap() = Some((4, time));
                *inner.result_size_mtime.lock().unwrap() = Some((4, time));
                read_body(&wrapper, object.clone()).await;
                assert!(
                    wrapper
                        .last_known_validator(&object.input.address)
                        .await
                        .is_some(),
                    "{path}: the matching first read publishes its validator"
                );
                // The backend now reports a size the body does not have.
                let later = time + std::time::Duration::from_secs(1);
                *inner.stat_size_mtime.lock().unwrap() = Some((3, later));
                *inner.result_size_mtime.lock().unwrap() = Some((3, later));
                let info = read_body(&wrapper, object.clone()).await;
                assert_eq!(info.size, Some(3), "{path} serves the declared size");
                assert_eq!(
                    wrapper.last_known_validator(&object.input.address).await,
                    None,
                    "{path}: the superseded validator is cleared"
                );
            }
        }

        #[tokio::test]
        async fn a_stale_weak_result_is_not_filed_under_the_newer_stat() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let object = request("test:///object");
            *inner.stat_etag.lock().unwrap() = Some("new".into());
            *inner.result_etag.lock().unwrap() = Some("old".into());
            for reads in 1..=2 {
                read_body(&wrapper, object.clone()).await;
                assert_eq!(inner.reads.load(Ordering::SeqCst), reads);
                assert_eq!(
                    wrapper
                        .last_known_validator(&object.input.address)
                        .await
                        .as_deref(),
                    Some("\0Wold")
                );
                assert!(
                    wrapper
                        .cache
                        .lookup(&wrapper.cache_key(&object.input.address, "\0Wnew"))
                        .unwrap()
                        .is_none()
                );
            }
        }

        #[tokio::test]
        async fn in_place_root_query_cancellation_never_starts_a_read_or_cache_work() {
            let (_dir, wrapper, inner, observer) = setup_with_root(
                EtagStrength::Weak,
                RootInfo {
                    reads_in_place: true,
                    ..test_root()
                },
            );
            let cancel = CancellationToken::new();
            cancel.cancel();
            assert!(
                matches!(wrapper.read(request("test:///object"), Some(cancel)).await,
                Err(error) if error.code() == ErrorCode::Cancelled)
            );
            *inner.root_info.lock().unwrap() =
                Err(Error::new(ErrorCode::Cancelled, "root query cancelled"));
            assert!(
                matches!(wrapper.materialize(request("test:///object"), None).await,
                Err(error) if error.code() == ErrorCode::Cancelled)
            );
            assert_eq!(inner.reads.load(Ordering::SeqCst), 0);
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 0);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
            assert_eq!(observer.0.load(Ordering::SeqCst), 0);
        }

        #[tokio::test]
        async fn a_blocked_async_locality_query_can_be_cancelled_without_starting_cache_work() {
            for materialize in [false, true] {
                let (_dir, wrapper, inner, observer) = setup_with_root(
                    EtagStrength::Weak,
                    RootInfo {
                        reads_in_place: true,
                        ..test_root()
                    },
                );
                let cancel = CancellationToken::new();
                let (started, entered) = tokio::sync::oneshot::channel();
                *inner.pause_root_query.lock().unwrap() = Some(started);
                let operation = async {
                    if materialize {
                        wrapper
                            .materialize(request("test:///object"), Some(cancel.clone()))
                            .await
                            .map(|_| ())
                    } else {
                        wrapper
                            .read(request("test:///object"), Some(cancel.clone()))
                            .await
                            .map(|_| ())
                    }
                };
                let cancelling = async {
                    let forwarded = entered.await.unwrap();
                    cancel.cancel();
                    assert!(forwarded.is_cancelled());
                };
                let (result, ()) = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                    tokio::join!(operation, cancelling)
                })
                .await
                .expect("cancellation must interrupt a backend that ignores its token");
                assert!(matches!(result, Err(error) if error.code() == ErrorCode::Cancelled));
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
                assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
                assert_eq!(inner.reads.load(Ordering::SeqCst), 0);
                assert_eq!(inner.materializes.load(Ordering::SeqCst), 0);
                assert_eq!(observer.0.load(Ordering::SeqCst), 0);
                assert_eq!(wrapper.cache.status().unwrap().entries, 0);
                assert!(
                    !wrapper
                        .watch_state
                        .has_candidate_scope(&Url::parse("test:///").unwrap())
                );
            }
        }

        #[test]
        fn whole_validator_matrix_and_key_domains() {
            let mut info = cached_object_info(Url::parse("test:///object").unwrap(), 4, None);
            let time = std::time::UNIX_EPOCH - std::time::Duration::from_millis(1);
            for strength in [
                EtagStrength::Strong,
                EtagStrength::Weak,
                EtagStrength::Unspecified,
            ] {
                info.etag_strength = strength;
                for etag in [None, Some(""), Some("opaque")] {
                    info.etag = etag.map(str::to_owned);
                    info.mtime = Some(time);
                    let fallback = etag.is_none();
                    let usable = fallback
                        || (etag == Some("opaque") && strength != EtagStrength::Unspecified);
                    assert_eq!(
                        ProvenValidator::whole_for_fill(&info, std::time::SystemTime::now())
                            .is_some(),
                        usable
                    );
                    assert_eq!(ProvenValidator::whole(&info).is_some(), usable);
                    if fallback {
                        assert_eq!(ProvenValidator::whole(&info).unwrap().etag(), "\0M4:-1");
                    }
                    info.mtime = None;
                    assert_eq!(ProvenValidator::whole(&info).is_some(), !fallback && usable);
                    info.mtime = Some(time);
                    info.size = None;
                    assert_eq!(ProvenValidator::whole(&info).is_some(), !fallback && usable);
                    info.size = Some(4);
                }
            }
            for token in ["\0Wopaque", "\0M4:-1", "\0Sopaque"] {
                info.etag = Some(token.into());
                info.etag_strength = EtagStrength::Strong;
                assert_ne!(ProvenValidator::whole(&info).unwrap().etag(), token);
            }
        }

        #[tokio::test]
        async fn a_strong_route_keeps_validating_and_filling() {
            let (_dir, wrapper, inner, observer) =
                setup_with_root(EtagStrength::Strong, test_root());
            let whole = request("test:///obj");
            let first = wrapper.materialize(whole.clone(), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);
            assert_eq!(
                wrapper
                    .last_known_validator(&whole.input.address)
                    .await
                    .as_deref(),
                Some("v1")
            );
            assert_ne!(first.path, inner.source);
            assert!(first.guard.is_some());
            let lookups_after_fill = observer.0.load(Ordering::SeqCst);

            let hit = wrapper.materialize(whole, None).await.unwrap();
            assert_eq!(hit.path, first.path);
            assert!(hit.guard.is_some());
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);
            assert!(observer.0.load(Ordering::SeqCst) > lookups_after_fill);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn a_strong_route_stats_once_for_cold_materializations_and_on_each_hit() {
            const FILES: usize = 5;
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let mut filled = Vec::new();
            for index in 0..FILES {
                let whole = request(&format!("test:///scene/{index}"));
                let local = wrapper.materialize(whole.clone(), None).await.unwrap();
                assert!(local.guard.is_some());
                assert_ne!(local.path, inner.source);
                assert_eq!(
                    wrapper
                        .last_known_validator(&whole.input.address)
                        .await
                        .as_deref(),
                    Some("v1")
                );
                filled.push((whole, local.path));
            }
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.materializes.load(Ordering::SeqCst), FILES);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);

            for (whole, path) in filled {
                let hit = wrapper.materialize(whole, None).await.unwrap();
                assert!(hit.guard.is_some());
                assert_eq!(hit.path, path);
            }
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1 + FILES);
            assert_eq!(inner.materializes.load(Ordering::SeqCst), FILES);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn a_strong_route_stats_once_for_cold_buffered_reads_and_on_each_hit() {
            const FILES: usize = 5;
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            for expected_stats in [1, 1 + FILES] {
                for index in 0..FILES {
                    let whole = request(&format!("test:///scene/{index}"));
                    let ReadResult::Bytes { bytes, .. } =
                        wrapper.read(whole.clone(), None).await.unwrap()
                    else {
                        panic!("expected a buffered read");
                    };
                    assert_eq!(bytes, b"body");
                    assert_eq!(
                        wrapper
                            .last_known_validator(&whole.input.address)
                            .await
                            .as_deref(),
                        Some("v1")
                    );
                }
                assert_eq!(inner.stats.load(Ordering::SeqCst), expected_stats);
                assert_eq!(inner.reads.load(Ordering::SeqCst), FILES);
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
            }
        }

        #[tokio::test]
        async fn a_cold_pinned_read_fills_only_when_the_result_matches_the_pin() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper
                .read(request("test:///identify"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

            let mut matching = request("test:///matching");
            matching.input.options.if_match = Some("v1".into());
            let address = matching.input.address.clone();
            wrapper.read(matching, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert!(
                wrapper
                    .cache
                    .lookup(&wrapper.cache_key(&address, "v1"))
                    .unwrap()
                    .is_some()
            );
            assert_eq!(
                wrapper.last_known_validator(&address).await.as_deref(),
                Some("v1")
            );

            let mut mismatched = request("test:///mismatched");
            mismatched.input.options.if_match = Some("v9".into());
            let address = mismatched.input.address.clone();
            wrapper.read(mismatched, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_no_cached_rows(&wrapper, &address).await;
        }

        #[tokio::test]
        async fn a_cold_unconditional_range_skips_stat_unless_range_fill_is_enabled() {
            let (_dir, mut wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper
                .read(request("test:///identify"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);

            let mut ranged = request("test:///range");
            ranged.input.options.range = Some(ByteRange {
                start: 0,
                end_inclusive: Some(1),
            });
            wrapper.read(ranged.clone(), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);

            wrapper.range_fill = Some(1024);
            ranged.input.address = Url::parse("test:///range-fill").unwrap();
            let ReadResult::Bytes { bytes, .. } = wrapper.read(ranged.clone(), None).await.unwrap()
            else {
                panic!("expected a buffered range fill");
            };
            assert_eq!(bytes, b"bo");
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);

            // A rejected whole fetch supplies evidence even when the caller gets an error.
            ranged.input.address = Url::parse("test:///weak-fill").unwrap();
            ranged.input.options.if_match = Some("v1".into());
            *inner.result_etag.lock().unwrap() = Some("v2".into());
            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);
            let error = wrapper.read(ranged, None).await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::PreconditionFailed);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 3);

            wrapper
                .read(request("test:///sibling"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 4);
        }

        #[tokio::test]
        async fn a_cold_pinned_range_skips_stat_and_forwards_the_pin() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper
                .read(request("test:///identify"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);

            let mut ranged = request("test:///pinned-range");
            ranged.input.options.range = Some(ByteRange {
                start: 0,
                end_inclusive: Some(1),
            });
            ranged.input.options.if_match = Some("v1".into());
            let address = ranged.input.address.clone();
            let options = ranged.input.options.clone();
            wrapper.read(ranged, None).await.unwrap();

            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert_eq!(inner.read_options.lock().unwrap().last(), Some(&options));
            assert_no_cached_rows(&wrapper, &address).await;
        }

        #[tokio::test]
        async fn a_weak_ranged_fallback_restores_validation_for_cold_siblings() {
            let (_dir, mut wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper.range_fill = Some(1);
            wrapper
                .read(request("test:///identify"), None)
                .await
                .unwrap();
            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);

            let mut ranged = request("test:///over-bound");
            ranged.input.options.range = Some(ByteRange {
                start: 0,
                end_inclusive: Some(0),
            });
            wrapper.read(ranged, None).await.unwrap();
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);

            wrapper
                .read(request("test:///sibling"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn a_weak_result_on_a_skipped_stat_restores_validation_for_siblings() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper.read(request("test:///a"), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);
            let weak = request("test:///b");
            wrapper.read(weak.clone(), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert!(
                wrapper
                    .last_known_validator(&weak.input.address)
                    .await
                    .is_some()
            );

            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Strong);
            for (url, expected_stats) in [("test:///c", 2), ("test:///d", 3)] {
                wrapper.read(request(url), None).await.unwrap();
                assert_eq!(inner.stats.load(Ordering::SeqCst), expected_stats);
            }
        }

        #[tokio::test]
        async fn a_weak_materialize_result_on_a_skipped_stat_restores_validation_for_siblings() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper
                .materialize(request("test:///a"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);
            let weak = request("test:///b");
            let local = wrapper.materialize(weak.clone(), None).await.unwrap();
            assert_eq!(local.info.etag_strength, EtagStrength::Weak);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert!(
                wrapper
                    .last_known_validator(&weak.input.address)
                    .await
                    .is_some()
            );

            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Strong);
            wrapper
                .materialize(request("test:///c"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn an_anonymous_weak_stat_restores_validation_for_cold_siblings() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper.read(request("test:///a"), None).await.unwrap();
            let sibling = request("test:///c");
            assert!(wrapper.skips_validator_stat(&sibling.input.address));

            *inner.strength.lock().unwrap() = EtagStrength::Weak;
            let stat = Request::new(StatRequest {
                address: Url::parse("test:///b").unwrap(),
                options: StatOptions::default(),
            });
            let info = wrapper.stat(stat, None).await.unwrap();
            assert_eq!(info.etag_strength, EtagStrength::Weak);
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);

            *inner.strength.lock().unwrap() = EtagStrength::Strong;
            wrapper.read(sibling, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn a_weak_stat_before_root_discovery_keeps_cold_siblings_validating() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            for (url, strength, root_queries) in [
                ("test:///weak", EtagStrength::Weak, 0),
                ("test:///identify", EtagStrength::Strong, 1),
            ] {
                *inner.strength.lock().unwrap() = strength;
                let stat = Request::new(StatRequest {
                    address: Url::parse(url).unwrap(),
                    options: StatOptions::default(),
                });
                assert_eq!(
                    wrapper.stat(stat, None).await.unwrap().etag_strength,
                    strength
                );
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), root_queries);
            }
            let cold = request("test:///cold");
            assert_eq!(
                wrapper.route_validators.lookup(&cold.input.address),
                Some(RouteValidator::Strong)
            );
            wrapper.read(cold, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
        }

        #[tokio::test]
        async fn a_weak_stat_under_an_untrusted_parent_keeps_a_new_strong_child_validating() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let parent = request("test:///parent-object");
            wrapper.materialize(parent.clone(), None).await.unwrap();
            let cold = request("test:///child/c");
            assert_eq!(
                wrapper.route_validators.lookup(&cold.input.address),
                Some(RouteValidator::Pending)
            );

            *inner.root_info.lock().unwrap() = Ok(RootInfo {
                root: Url::parse("test:///child/").unwrap(),
                ..test_root()
            });
            for (url, strength, root_queries) in [
                ("test:///child/a", EtagStrength::Weak, 1),
                ("test:///child/b", EtagStrength::Strong, 2),
            ] {
                *inner.strength.lock().unwrap() = strength;
                let stat = Request::new(StatRequest {
                    address: Url::parse(url).unwrap(),
                    options: StatOptions::default(),
                });
                assert_eq!(
                    wrapper.stat(stat, None).await.unwrap().etag_strength,
                    strength
                );
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), root_queries);
            }
            assert_eq!(
                wrapper.route_validators.lookup(&parent.input.address),
                Some(RouteValidator::Pending)
            );
            assert_eq!(
                wrapper.route_validators.lookup(&cold.input.address),
                Some(RouteValidator::Strong)
            );
            assert_eq!(inner.stats.load(Ordering::SeqCst), 3);
            wrapper.read(cold, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 4);
        }

        #[tokio::test]
        async fn a_strong_ancestor_preserves_nested_weak_evidence_for_a_child_discovered_later() {
            let team = RootInfo {
                root: Url::parse("test:///team/").unwrap(),
                ..test_root()
            };
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, team);
            let parent = request("test:///team/parent");
            wrapper.materialize(parent.clone(), None).await.unwrap();
            assert_eq!(
                wrapper.route_validators.lookup(&parent.input.address),
                Some(RouteValidator::Pending)
            );

            for (url, root, strength, root_queries) in [
                (
                    "test:///team/models/a",
                    "test:///team/",
                    EtagStrength::Weak,
                    1,
                ),
                ("test:///other", "test:///", EtagStrength::Strong, 2),
                (
                    "test:///team/models/b",
                    "test:///team/models/",
                    EtagStrength::Strong,
                    3,
                ),
            ] {
                *inner.root_info.lock().unwrap() = Ok(RootInfo {
                    root: Url::parse(root).unwrap(),
                    ..test_root()
                });
                *inner.strength.lock().unwrap() = strength;
                let stat = Request::new(StatRequest {
                    address: Url::parse(url).unwrap(),
                    options: StatOptions::default(),
                });
                assert_eq!(
                    wrapper.stat(stat, None).await.unwrap().etag_strength,
                    strength
                );
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), root_queries);
            }

            let cold = request("test:///team/models/c");
            assert_eq!(
                wrapper.route_validators.lookup(&cold.input.address),
                Some(RouteValidator::Strong)
            );
            assert_eq!(inner.stats.load(Ordering::SeqCst), 4);
            wrapper.read(cold, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 5);
        }

        #[tokio::test]
        async fn an_overflowing_weak_mount_leaves_a_clean_sibling_mount_with_one_validator_stat() {
            let weak = RootInfo {
                root: Url::parse("test://bucket/weak/").unwrap(),
                ..test_root()
            };
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, weak);
            let first = request("test://bucket/weak/first");
            wrapper.materialize(first.clone(), None).await.unwrap();
            assert_eq!(
                wrapper.reads_in_place(&first, None).await.unwrap(),
                (false, false)
            );
            for i in 0..65 {
                let stat = Request::new(StatRequest {
                    address: Url::parse(&format!("test://bucket/weak/{i}")).unwrap(),
                    options: StatOptions::default(),
                });
                wrapper.stat(stat, None).await.unwrap();
            }
            let weak_stats = inner.stats.load(Ordering::SeqCst);
            assert_eq!(weak_stats, 66);

            *inner.root_info.lock().unwrap() = Ok(RootInfo {
                root: Url::parse("test://bucket/models/").unwrap(),
                ..test_root()
            });
            *inner.strength.lock().unwrap() = EtagStrength::Strong;
            for i in 0..5 {
                wrapper
                    .read(request(&format!("test://bucket/models/{i}")), None)
                    .await
                    .unwrap();
                assert_eq!(inner.stats.load(Ordering::SeqCst), weak_stats + 1);
            }
            assert_eq!(inner.reads.load(Ordering::SeqCst), 5);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn a_weak_identifying_stat_keeps_siblings_validating_after_a_strong_result() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Strong);
            wrapper
                .materialize(request("test:///a"), None)
                .await
                .unwrap();
            let sibling = request("test:///b");
            assert_eq!(
                wrapper.route_validators.lookup(&sibling.input.address),
                Some(RouteValidator::Strong)
            );
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            wrapper.materialize(sibling, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn unidentified_and_untrusted_routes_stat_new_addresses() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let first = request("test:///a");
            assert_eq!(wrapper.route_validators.lookup(&first.input.address), None);
            wrapper.read(first, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

            let sibling = request("test:///b");
            assert_eq!(
                wrapper.route_validators.lookup(&sibling.input.address),
                Some(RouteValidator::Pending)
            );
            wrapper.read(sibling, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn a_live_availability_marker_keeps_the_stat_after_content_eviction() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let whole = request("test:///a");
            let address = &whole.input.address;
            wrapper.read(whole.clone(), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            wrapper
                .cache
                .remove_index(&wrapper.cache_key(address, "v1"))
                .unwrap();
            assert!(wrapper.fallback_may_be_live(address));
            assert!(
                !wrapper
                    .cache
                    .has_any_with_prefix(&wrapper.cache_key(address, ""))
                    .unwrap()
            );

            wrapper.read(whole, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
        }

        #[tokio::test]
        async fn a_content_row_without_a_marker_requires_a_stat_only_for_its_exact_address() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper.read(request("test:///a"), None).await.unwrap();
            let cached = request("test:///scene.usda");
            let address = &cached.input.address;
            wrapper
                .cache
                .put_validated(
                    &wrapper.cache_key(address, "v1"),
                    b"body",
                    Some(&strong_record("v1")),
                )
                .unwrap();
            assert!(!wrapper.fallback_may_be_live(address));

            wrapper
                .read(request("test:///scene.usd"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);

            let ReadResult::Bytes { bytes, .. } = wrapper.read(cached, None).await.unwrap() else {
                panic!("expected cached bytes");
            };
            assert_eq!(bytes, b"body");
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(inner.reads.load(Ordering::SeqCst), 2);
        }

        async fn assert_no_cached_rows(wrapper: &ByteCacheWrapper, address: &Url) {
            assert_eq!(wrapper.last_known_validator(address).await, None);
            // A discarded seed has no row, even one without a validator.
            let availability_key = availability_index_key(&wrapper.partition, address);
            assert!(wrapper.cache.entry(&availability_key).unwrap().is_none());
            assert!(!wrapper.fallback_may_be_live(address));
            assert!(
                !wrapper
                    .cache
                    .has_any_with_prefix(&wrapper.cache_key(address, ""))
                    .unwrap()
            );
        }

        #[tokio::test]
        async fn failed_cold_reads_leave_no_rows_markers_or_watch_candidates() {
            let (_dir, mut wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            wrapper.read(request("test:///a"), None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            wrapper.watch_state = CacheWatchState::new(true);
            let scope = test_root().root;
            for (url, code) in [
                ("test:///missing", ErrorCode::NotFound),
                ("test:///refused", ErrorCode::PermissionDenied),
            ] {
                let whole = request(url);
                let result = wrapper.read(whole.clone(), None).await;
                assert!(matches!(result, Err(error) if error.code() == code));
                assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
                assert_no_cached_rows(&wrapper, &whole.input.address).await;
                assert!(!wrapper.watch_state.has_candidate_scope(&scope));
            }
            assert_eq!(inner.reads.load(Ordering::SeqCst), 3);
        }

        fn observe_watch_drop(
            inner: &InPlaceInner,
        ) -> tokio::sync::mpsc::Receiver<std::thread::ThreadId> {
            struct Watch(tokio::sync::mpsc::Sender<std::thread::ThreadId>);

            impl Iterator for Watch {
                type Item = Result<ChangeEvent>;

                fn next(&mut self) -> Option<Self::Item> {
                    None
                }
            }

            impl Drop for Watch {
                fn drop(&mut self) {
                    let _ = self.0.try_send(std::thread::current().id());
                }
            }

            let (dropped, receiver) = tokio::sync::mpsc::channel(1);
            *inner.next_watch.lock().unwrap() = Some(ChangeStream::from_iter(Watch(dropped)));
            receiver
        }

        fn assert_queued_watch_sweep_cancelled(drop_future: bool) {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(1)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async {
                let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
                let object = request("test:///dir/object");
                wrapper.read(object.clone(), None).await.unwrap();
                let mut dropped = observe_watch_drop(&inner);

                let (release, wait) = std::sync::mpsc::channel();
                let (started, running) = tokio::sync::oneshot::channel();
                let blocked = tokio::task::spawn_blocking(move || {
                    started.send(()).unwrap();
                    let _ = wait.recv();
                    std::thread::current().id()
                });
                running.await.unwrap();
                let cancel = CancellationToken::new();
                let mut opening = wrapper.watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: object.input.address.join(".").unwrap(),
                        options: Default::default(),
                    }),
                    (!drop_future).then(|| cancel.clone()),
                );
                assert!(futures::poll!(&mut opening).is_pending());
                assert!(inner.next_watch.lock().unwrap().is_none());
                if drop_future {
                    drop(opening);
                    release.send(()).unwrap();
                } else {
                    cancel.cancel();
                    release.send(()).unwrap();
                    assert_eq!(opening.await.unwrap_err().code(), ErrorCode::Cancelled);
                }
                let blocking_thread = blocked.await.unwrap();
                let drop_thread =
                    tokio::time::timeout(std::time::Duration::from_secs(5), dropped.recv())
                        .await
                        .expect("cancelled open must dispose of the backend stream");
                assert_eq!(drop_thread, Some(blocking_thread));

                // This lookup runs after the queued sweep on the only blocking thread.
                assert_eq!(
                    wrapper
                        .last_known_validator(&object.input.address)
                        .await
                        .as_deref(),
                    Some("v1")
                );
            });
        }

        #[test]
        fn dropping_a_caller_watch_open_cancels_its_queued_sweep() {
            assert_queued_watch_sweep_cancelled(true);
        }

        #[tokio::test]
        async fn a_push_watch_clears_availability_before_delivering_the_change() {
            use futures::StreamExt as _;

            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let object = request("test:///dir/obj");
            let modified = ChangeEvent::Object {
                address: object.input.address.clone(),
                kind: ChangeKind::Modified,
                etag: Some("v2".into()),
                version: None,
                size: None,
                mtime: None,
                at: std::time::UNIX_EPOCH,
            };
            *inner.next_watch.lock().unwrap() = Some(ChangeStream::from_stream(
                futures::stream::iter([Ok(modified.clone())]).chain(futures::stream::pending()),
            ));
            let watch = wrapper
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: Url::parse("test:///dir/").unwrap(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert!(watch.is_push());

            wrapper.read(object.clone(), None).await.unwrap();
            assert_eq!(
                wrapper
                    .last_known_validator(&object.input.address)
                    .await
                    .as_deref(),
                Some("v1")
            );
            assert_eq!(watch.into_stream().next().await.unwrap().unwrap(), modified);
            assert_eq!(
                wrapper.last_known_validator(&object.input.address).await,
                None
            );
        }

        #[tokio::test]
        async fn a_caller_watch_delivers_changes_when_its_open_sweep_fails() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let object = request("test:///private-capability/obj");
            wrapper.read(object.clone(), None).await.unwrap();
            let db = rusqlite::Connection::open(
                wrapper
                    .cache
                    .status()
                    .unwrap()
                    .state_dir
                    .join("index.sqlite"),
            )
            .unwrap();
            db.execute_batch(
                "CREATE TRIGGER refuse_removal BEFORE DELETE ON entries
                 WHEN OLD.resolved_target LIKE '%/private-capability/obj'
                 BEGIN SELECT RAISE(ABORT, 'private-capability'); END;",
            )
            .unwrap();

            let modified = ChangeEvent::Object {
                address: object.input.address.clone(),
                kind: ChangeKind::Modified,
                etag: Some("v2".into()),
                version: None,
                size: None,
                mtime: None,
                at: std::time::UNIX_EPOCH,
            };
            *inner.next_watch.lock().unwrap() = Some(ChangeStream::from_iter(std::iter::once(Ok(
                modified.clone(),
            ))));
            let logs = ovstorage_test_log::ThreadLogs::start();
            let mut watch = wrapper
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: Url::parse("test:///private-capability/").unwrap(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert!(!watch.is_push());
            let warnings = logs.events_at(tracing::Level::WARN);
            assert_eq!(warnings.len(), 1);
            assert_eq!(warnings[0].field_text("code"), Some("StateRootUnavailable"));
            assert_eq!(warnings[0].field_text("prefix"), Some("test"));
            assert!(!warnings[0].rendered().contains("private-capability"));
            assert_eq!(
                wrapper
                    .last_known_validator(&object.input.address)
                    .await
                    .as_deref(),
                Some("v1")
            );
            db.execute_batch("DROP TRIGGER refuse_removal").unwrap();
            assert_eq!(watch.next().unwrap().unwrap(), modified);
            assert_eq!(
                wrapper.last_known_validator(&object.input.address).await,
                None
            );
        }

        #[test]
        fn a_caller_watch_open_propagates_sweep_cancellation() {
            assert_queued_watch_sweep_cancelled(false);
        }

        #[tokio::test]
        async fn a_caller_watch_open_clears_an_availability_row_filled_before_it() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let object = request("test:///dir/obj");
            wrapper.read(object.clone(), None).await.unwrap();
            let reads_after_fill = inner.reads.load(Ordering::SeqCst);
            assert_eq!(
                wrapper
                    .last_known_validator(&object.input.address)
                    .await
                    .as_deref(),
                Some("v1")
            );

            // A cache miss can still read from the backend after a failed stat.
            // Take both operations offline for the reads on either side of the open.
            let offline = inner.source.with_extension("offline");
            std::fs::rename(&inner.source, &offline).unwrap();
            let ReadResult::Bytes { bytes, .. } = wrapper.read(object.clone(), None).await.unwrap()
            else {
                panic!("expected buffered bytes during the outage");
            };
            assert_eq!(bytes, b"body");
            assert_eq!(inner.reads.load(Ordering::SeqCst), reads_after_fill);

            // Clearing an existing fallback must work when the index can delete
            // rows but cannot publish a replacement value.
            let db = rusqlite::Connection::open(
                wrapper
                    .cache
                    .status()
                    .unwrap()
                    .state_dir
                    .join("index.sqlite"),
            )
            .unwrap();
            db.execute_batch(
                "CREATE TRIGGER refuse_replacement BEFORE UPDATE OF cas_key ON entries
                 BEGIN SELECT RAISE(ABORT, 'replacement refused'); END;",
            )
            .unwrap();
            let _watch = wrapper
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: Url::parse("test:///dir/").unwrap(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(
                wrapper.last_known_validator(&object.input.address).await,
                None
            );
            db.execute_batch("DROP TRIGGER refuse_replacement").unwrap();
            let error = wrapper.read(object.clone(), None).await.unwrap_err();
            assert_eq!(error.code(), ErrorCode::Transient);

            std::fs::rename(offline, &inner.source).unwrap();
            let stats_before_recovery = inner.stats.load(Ordering::SeqCst);
            let reads_before_recovery = inner.reads.load(Ordering::SeqCst);
            let ReadResult::Bytes { bytes, .. } = wrapper.read(object.clone(), None).await.unwrap()
            else {
                panic!("expected buffered bytes after validation");
            };
            assert_eq!(bytes, b"body");
            assert_eq!(
                inner.stats.load(Ordering::SeqCst),
                stats_before_recovery + 1
            );
            assert_eq!(inner.reads.load(Ordering::SeqCst), reads_before_recovery);

            *inner.stat_etag.lock().unwrap() = Some("v2".into());
            *inner.result_etag.lock().unwrap() = Some("v2".into());
            std::fs::write(&inner.source, b"next").unwrap();
            let address = object.input.address.clone();
            let ReadResult::Bytes { bytes, .. } = wrapper.read(object, None).await.unwrap() else {
                panic!("expected the replacement body");
            };
            assert_eq!(bytes, b"next");
            assert_eq!(
                wrapper.last_known_validator(&address).await.as_deref(),
                Some("v2")
            );
            assert!(
                wrapper
                    .cache
                    .entry(&wrapper.cache_key(&address, "v2"))
                    .unwrap()
                    .is_some()
            );
        }

        #[tokio::test]
        async fn a_caller_watch_sweeps_many_rows_without_disabling_weak_caching() {
            let root = test_root();
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, root.clone());
            let outside = request("test:///outside").input.address;
            seed_fallback(&wrapper.cache, &outside, "v1").await;
            let prefix = Url::parse("test:///watched/").unwrap();
            // Share the seeded validator blob across enough index rows to exceed
            // the snapshot limit without staging a thousand identical blobs.
            let db = wrapper
                .cache
                .status()
                .unwrap()
                .state_dir
                .join("index.sqlite");
            rusqlite::Connection::open(db)
                .unwrap()
                .execute(
                    "WITH RECURSIVE children(n) AS (
                         VALUES(0) UNION ALL SELECT n + 1 FROM children WHERE n < 1024
                     )
                     INSERT INTO entries (resolved_target, cas_key, size, updated_unix_ms, last_access_unix_ms)
                     SELECT ?1 || n, cas_key, size, updated_unix_ms, last_access_unix_ms
                     FROM entries CROSS JOIN children WHERE resolved_target = ?2",
                    rusqlite::params![
                        availability_index_key(&wrapper.partition, &prefix),
                        availability_index_key(&wrapper.partition, &outside),
                    ],
                )
                .unwrap();
            assert!(
                wrapper
                    .cache
                    .entry(&availability_index_key("p", &prefix.join("1024").unwrap()))
                    .unwrap()
                    .is_some()
            );

            let _watch = wrapper
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix,
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            for index in 0..=1024 {
                let address = Url::parse(&format!("test:///watched/{index}")).unwrap();
                assert!(
                    wrapper
                        .cache
                        .entry(&availability_index_key("p", &address))
                        .unwrap()
                        .is_none()
                );
            }
            assert_eq!(
                wrapper.last_known_validator(&outside).await.as_deref(),
                Some("v1")
            );
            let watched = request("test:///watched/0");
            for _ in 0..2 {
                let local = wrapper.materialize(watched.clone(), None).await.unwrap();
                assert!(local.guard.is_some());
                assert_eq!(local.info.etag_strength, EtagStrength::Weak);
                assert_eq!(std::fs::read(local.path).unwrap(), b"body");
            }
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn a_failed_delete_fences_a_stream_started_after_a_watch_open() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let mut object = request("test:///dir/stream");
            let address = object.input.address.clone();
            wrapper.read(object.clone(), None).await.unwrap();
            assert_eq!(
                wrapper.last_known_validator(&address).await.as_deref(),
                Some("v1")
            );
            let _watch = wrapper
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: address.join(".").unwrap(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            assert_eq!(wrapper.last_known_validator(&address).await, None);

            // A new backend version makes the next read miss the retained body.
            inner
                .write(
                    Request::new(WriteRequest {
                        address: address.clone(),
                        body: Body::Bytes(b"next".to_vec()),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            object.extensions.remove(READ_TO_BYTES_EXTENSION);
            let ReadResult::Stream { stream, info } = wrapper.read(object, None).await.unwrap()
            else {
                panic!("expected a streaming cache miss");
            };
            assert_eq!(info.etag.as_deref(), Some("v2"));

            let error = wrapper
                .delete(
                    Request::new(DeleteRequest {
                        address: address.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::Transient);
            assert!(!inner.source.exists());
            assert_eq!(buffer_read_stream(stream, None).await.unwrap(), b"next");
            assert_eq!(wrapper.last_known_validator(&address).await, None);
        }

        #[tokio::test]
        async fn a_strong_write_through_on_a_weak_route_keeps_its_fallback_reachable() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let object = request("test:///written");
            wrapper.materialize(object.clone(), None).await.unwrap();
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);

            wrapper
                .write(
                    Request::new(WriteRequest {
                        address: object.input.address.clone(),
                        body: Body::Bytes(b"next".to_vec()),
                        options: WriteOptions::default(),
                    }),
                    None,
                )
                .await
                .unwrap();
            std::fs::remove_file(&inner.source).unwrap();

            let fallback = wrapper.materialize(object, None).await.unwrap();
            assert!(fallback.guard.is_some());
            assert_eq!(fallback.info.etag.as_deref(), Some("v2"));
            assert_eq!(std::fs::read(fallback.path).unwrap(), b"next");
            assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn an_anonymous_explicit_strong_stat_promotes_only_the_selected_child() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let parent = request("test:///parent-object");
            wrapper.materialize(parent.clone(), None).await.unwrap();
            let whole = request("test:///child/object");
            *inner.root_info.lock().unwrap() = Ok(RootInfo {
                root: Url::parse("test:///child/").unwrap(),
                ..test_root()
            });
            let address = &whole.input.address;
            wrapper
                .cache
                .put_validated(
                    &wrapper.cache_key(address, "v1"),
                    b"body",
                    Some(&strong_record("v1")),
                )
                .unwrap();
            *inner.strength.lock().unwrap() = EtagStrength::Strong;
            *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);
            let stat = Request::new(StatRequest {
                address: address.clone(),
                options: StatOptions::default(),
            });

            let mut credentialed = stat.clone();
            credentialed
                .extensions
                .insert(ext::RESOLVED_OAUTH_CREDENTIAL, vec![1]);
            wrapper.stat(credentialed.clone(), None).await.unwrap();
            assert_eq!(
                wrapper.route_validators.lookup(address),
                Some(RouteValidator::Pending)
            );
            wrapper.stat(stat, None).await.unwrap();
            assert_eq!(
                wrapper.route_validators.lookup(address),
                Some(RouteValidator::Strong)
            );
            let hit = wrapper.materialize(whole, None).await.unwrap();
            assert!(hit.guard.is_some());
            assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);
            *inner.strength.lock().unwrap() = EtagStrength::Weak;
            assert_ne!(
                wrapper.materialize(parent, None).await.unwrap().path,
                inner.source
            );
            assert_eq!(inner.stats.load(Ordering::SeqCst), 5);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 2);

            wrapper.stat(credentialed, None).await.unwrap();
            *inner.strength.lock().unwrap() = EtagStrength::Strong;
            *inner.result_strength.lock().unwrap() = None;
            wrapper
                .read(request("test:///child/cold-sibling"), None)
                .await
                .unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 6);
        }

        #[tokio::test]
        async fn a_strong_default_range_stat_or_result_promotes_only_the_selected_child() {
            for strong_stat in [true, false] {
                let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
                let parent = request("test:///parent-object");
                wrapper.materialize(parent.clone(), None).await.unwrap();
                let whole = request("test:///child/object");
                *inner.root_info.lock().unwrap() = Ok(RootInfo {
                    root: Url::parse("test:///child/").unwrap(),
                    ..test_root()
                });
                wrapper
                    .cache
                    .put_validated(
                        &wrapper.cache_key(&whole.input.address, "v1"),
                        b"body",
                        Some(&strong_record("v1")),
                    )
                    .unwrap();
                if strong_stat {
                    *inner.strength.lock().unwrap() = EtagStrength::Strong;
                    *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);
                } else {
                    *inner.result_strength.lock().unwrap() = Some(EtagStrength::Strong);
                }

                let mut ranged = whole.clone();
                ranged.input.options.range = Some(ByteRange {
                    start: 1,
                    end_inclusive: Some(2),
                });
                wrapper.read(ranged, None).await.unwrap();
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    usize::from(!strong_stat)
                );
                assert_eq!(
                    wrapper.route_validators.lookup(&whole.input.address),
                    Some(RouteValidator::Strong)
                );
                *inner.strength.lock().unwrap() = EtagStrength::Strong;
                *inner.result_strength.lock().unwrap() = Some(EtagStrength::Weak);
                let hit = wrapper.materialize(whole, None).await.unwrap();
                assert!(hit.guard.is_some());
                assert_eq!(inner.materializes.load(Ordering::SeqCst), 1);
                *inner.strength.lock().unwrap() = EtagStrength::Weak;
                assert_ne!(
                    wrapper.materialize(parent, None).await.unwrap().path,
                    inner.source
                );
                assert_eq!(inner.stats.load(Ordering::SeqCst), 4);
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), 2);
            }
        }

        #[tokio::test]
        async fn cancelling_a_read_waiting_for_discovery_leaves_the_origin_retryable() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let object = request("test:///object");
            let held = wrapper
                .discovery_lock_for(&object.input.address)
                .lock_owned()
                .await;
            let cancel = CancellationToken::new();
            let mut read = wrapper.read(object.clone(), Some(cancel.clone()));
            assert!(futures::poll!(&mut read).is_pending());
            assert_eq!(inner.stats.load(Ordering::SeqCst), 1);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 0);
            cancel.cancel();
            let result = tokio::time::timeout(std::time::Duration::from_secs(5), read)
                .await
                .expect("the caller can cancel while another discovery holds the lock");
            assert!(matches!(result, Err(error) if error.code() == ErrorCode::Cancelled));
            assert_eq!(inner.reads.load(Ordering::SeqCst), 0);

            drop(held);
            wrapper.read(object, None).await.unwrap();
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
        }

        #[tokio::test]
        async fn unrelated_origins_identify_concurrently() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let first = request("s3://first/object");
            let second = request("s3://second/object");
            let first_probe = wrapper
                .lookup_etag(&first.extensions, &first.input.address, None)
                .await
                .unwrap();
            let second_probe = wrapper
                .lookup_etag(&second.extensions, &second.input.address, None)
                .await
                .unwrap();
            let first_query = wrapper.identify_validator_route(&first, &first_probe, None);
            let second_query = wrapper.identify_validator_route(&second, &second_probe, None);
            tokio::pin!(first_query, second_query);

            // The test backend yields inside root_info_for, keeping both queries in flight.
            assert!(futures::poll!(&mut first_query).is_pending());
            assert!(futures::poll!(&mut second_query).is_pending());
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 2);
            let (first_root, second_root) = tokio::join!(first_query, second_query);
            assert!(first_root.unwrap().is_none() && second_root.unwrap().is_none());
        }

        #[tokio::test]
        async fn failed_first_fetches_share_strength_identification() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Weak, test_root());
            let missing = request("s3:///missing");
            let (read, local) = tokio::join!(
                wrapper.read(missing.clone(), None),
                wrapper.materialize(missing, None),
            );
            assert!(read.is_err() && local.is_err());
            let found = request("s3:///found");
            wrapper.read(found.clone(), None).await.unwrap();
            wrapper.read(found, None).await.unwrap();
            assert_eq!(inner.stats.load(Ordering::SeqCst), 4);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
        }

        #[test]
        fn implicit_fill_local_age_boundary_uses_the_floored_mtime() {
            let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            let mut info = cached_object_info(Url::parse("test:///age-boundary").unwrap(), 4, None);
            info.mtime = Some(base + std::time::Duration::from_millis(789));
            assert!(
                ProvenValidator::whole_for_fill(
                    &info,
                    base + std::time::Duration::from_millis(1_999)
                )
                .is_none()
            );
            let admitted = ProvenValidator::whole_for_fill(
                &info,
                base + std::time::Duration::from_millis(2_000),
            )
            .expect("exactly two seconds after the floored mtime admits the fill");
            assert_eq!(admitted.key, ProvenValidator::whole(&info).unwrap().key);
        }

        #[tokio::test]
        async fn implicit_fill_uses_the_clock_before_read_and_materialize() {
            for materialize in [false, true] {
                let (_dir, mut wrapper, inner, _) =
                    setup_with_root(EtagStrength::Unspecified, test_root());
                let object = request("test:///clock-crossing/bytes");
                let address = &object.input.address;
                let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                let mtime = base + std::time::Duration::from_millis(789);
                let clock = Arc::new(Mutex::new(base + std::time::Duration::from_millis(1_999)));
                wrapper.fill_clock = Some(clock.clone());
                *inner.stat_etag.lock().unwrap() = None;
                *inner.result_etag.lock().unwrap() = None;
                *inner.stat_size_mtime.lock().unwrap() = Some((4, mtime));
                *inner.result_size_mtime.lock().unwrap() = Some((4, mtime));
                let info = inner.delegate(address.clone()).unwrap().info;
                let validator = ProvenValidator::whole(&info).unwrap().key;
                let key = wrapper.cache_key(address, &validator);

                // The inner fetch straddles the boundary without advancing the
                // clock used at its start. Sampling at completion would admit it.
                let pause = Arc::new(tokio::sync::Barrier::new(2));
                if materialize {
                    *inner.before_materialize.lock().unwrap() = Some(pause.clone());
                } else {
                    *inner.before_read.lock().unwrap() = Some(pause.clone());
                }
                let pending = async {
                    if materialize {
                        let local = wrapper.materialize(object.clone(), None).await.unwrap();
                        assert_eq!(local.path, inner.source);
                        assert!(local.guard.is_none());
                        assert_eq!(std::fs::read(local.path).unwrap(), b"body");
                    } else {
                        assert_eq!(read_body(&wrapper, object.clone()).await.mtime, Some(mtime));
                    }
                };
                tokio::pin!(pending);
                tokio::select! {
                    _ = pause.wait() => {},
                    _ = &mut pending => panic!("fetch must pause before the clock advances"),
                }
                *clock.lock().unwrap() = base + std::time::Duration::from_millis(2_000);
                tokio::join!(pending, pause.wait());
                assert!(
                    wrapper.cache.entry(&key).unwrap().is_none(),
                    "materialize={materialize}"
                );
                assert_eq!(wrapper.last_known_validator(address).await, None);

                // A new fetch starting at the boundary can publish the same
                // body, proving that the first refusal was about read-start age.
                if materialize {
                    let local = wrapper.materialize(object.clone(), None).await.unwrap();
                    assert!(local.guard.is_some());
                    assert_eq!(std::fs::read(local.path).unwrap(), b"body");
                } else {
                    read_body(&wrapper, object.clone()).await;
                }
                assert!(wrapper.cache.entry(&key).unwrap().is_some());
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some(validator.as_str())
                );
            }
        }

        #[tokio::test]
        async fn age_rejected_reads_keep_fallback_published_during_the_fetch() {
            for materialize in [false, true] {
                let (_dir, wrapper, inner, _) =
                    setup_with_root(EtagStrength::Unspecified, test_root());
                let object = request("test:///age-rejected-race/bytes");
                let address = &object.input.address;
                let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                *inner.stat_etag.lock().unwrap() = None;
                *inner.result_etag.lock().unwrap() = None;
                *inner.stat_size_mtime.lock().unwrap() = Some((4, old));
                *inner.result_size_mtime.lock().unwrap() = Some((4, old));
                read_body(&wrapper, object.clone()).await;
                let initial = wrapper.last_known_validator(address).await.unwrap();

                // Pause V2 inside the inner fetch, AFTER the wrapper snapshots V1.
                let fresh = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
                *inner.stat_size_mtime.lock().unwrap() = Some((4, fresh));
                *inner.result_size_mtime.lock().unwrap() = Some((4, fresh));
                let pause = Arc::new(tokio::sync::Barrier::new(2));
                if materialize {
                    *inner.before_materialize.lock().unwrap() = Some(pause.clone());
                } else {
                    *inner.before_read.lock().unwrap() = Some(pause.clone());
                }
                let pending = async {
                    if materialize {
                        let local = wrapper.materialize(object.clone(), None).await.unwrap();
                        assert_eq!(local.path, inner.source);
                        assert!(local.guard.is_none());
                        assert_eq!(local.info.mtime, Some(fresh));
                    } else {
                        assert_eq!(read_body(&wrapper, object.clone()).await.mtime, Some(fresh));
                    }
                };
                tokio::pin!(pending);
                tokio::select! {
                    _ = pause.wait() => {},
                    _ = &mut pending => panic!("fetch must wait after the read-start snapshot"),
                }
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some(initial.as_str())
                );

                // A different, complete read publishes V3 while V2 is pending.
                *inner.strength.lock().unwrap() = EtagStrength::Strong;
                *inner.stat_etag.lock().unwrap() = Some("v3".into());
                *inner.result_etag.lock().unwrap() = Some("v3".into());
                std::fs::write(&inner.source, b"late").unwrap();
                let ReadResult::Bytes { bytes, .. } =
                    wrapper.read(object.clone(), None).await.unwrap()
                else {
                    panic!("buffered concurrent fill");
                };
                assert_eq!(bytes, b"late");
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some("v3")
                );

                *inner.strength.lock().unwrap() = EtagStrength::Unspecified;
                *inner.stat_etag.lock().unwrap() = None;
                *inner.result_etag.lock().unwrap() = None;
                std::fs::write(&inner.source, b"body").unwrap();
                tokio::join!(pending, pause.wait());
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some("v3")
                );
                assert!(
                    wrapper
                        .cache
                        .get_entry_async(&wrapper.cache_key(address, "v3"))
                        .await
                        .unwrap()
                        .is_some()
                );
                *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                let ReadResult::Bytes { bytes, .. } =
                    wrapper.read(object.clone(), None).await.unwrap()
                else {
                    panic!("buffered outage hit");
                };
                assert_eq!(
                    bytes, b"late",
                    "materialize={materialize}: V3 still serves outages"
                );
            }
        }

        #[tokio::test]
        async fn age_rejected_reads_do_not_abort_in_flight_write_throughs() {
            for materialize in [false, true] {
                for mode in ["bytes", "stream", "write_stream"] {
                    let (_dir, wrapper, inner, _) =
                        setup_with_root(EtagStrength::Unspecified, test_root());
                    let object = request("test:///age-rejected-write-through/bytes");
                    let address = &object.input.address;
                    let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                    *inner.stat_etag.lock().unwrap() = None;
                    *inner.result_etag.lock().unwrap() = None;
                    *inner.stat_size_mtime.lock().unwrap() = Some((4, old));
                    *inner.result_size_mtime.lock().unwrap() = Some((4, old));
                    read_body(&wrapper, object.clone()).await;
                    let initial = wrapper.last_known_validator(address).await.unwrap();

                    // Pause an age-rejected fetch after it snapshots V1.
                    let fresh = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
                    *inner.stat_size_mtime.lock().unwrap() = Some((4, fresh));
                    *inner.result_size_mtime.lock().unwrap() = Some((4, fresh));
                    let fetch_pause = Arc::new(tokio::sync::Barrier::new(2));
                    if materialize {
                        *inner.before_materialize.lock().unwrap() = Some(fetch_pause.clone());
                    } else {
                        *inner.before_read.lock().unwrap() = Some(fetch_pause.clone());
                    }
                    let pending = async {
                        if materialize {
                            let local = wrapper.materialize(object.clone(), None).await.unwrap();
                            assert_eq!(local.path, inner.source);
                            assert!(local.guard.is_none());
                            assert_eq!(local.info.mtime, Some(fresh));
                        } else {
                            assert_eq!(
                                read_body(&wrapper, object.clone()).await.mtime,
                                Some(fresh)
                            );
                        }
                    };
                    tokio::pin!(pending);
                    tokio::select! {
                        _ = fetch_pause.wait() => {},
                        _ = &mut pending => panic!("fetch must wait after the read-start snapshot"),
                    }
                    assert_eq!(
                        wrapper.last_known_validator(address).await.as_deref(),
                        Some(initial.as_str())
                    );

                    // Start a write-through and pause inside the inner write, after
                    // MutationGuard tombstoned V1 and TeeRegistration captured the
                    // generation slot.
                    let write_pause = Arc::new(tokio::sync::Barrier::new(2));
                    *inner.before_write.lock().unwrap() = Some(write_pause.clone());
                    let write_req = Request::new(WriteRequest {
                        address: address.clone(),
                        body: if mode == "bytes" {
                            Body::Bytes(b"wtv2".to_vec())
                        } else {
                            Body::Stream(BodyStream::from_iter(std::iter::once(Ok(
                                b"wtv2".to_vec()
                            ))))
                        },
                        options: WriteOptions::default(),
                    });
                    let writing = async {
                        let written = if mode == "write_stream" {
                            wrapper.write_stream(write_req, None).await.unwrap()
                        } else {
                            wrapper.write(write_req, None).await.unwrap()
                        };
                        assert_eq!(written.info.etag.as_deref(), Some("v2"));
                    };
                    tokio::pin!(writing);
                    tokio::select! {
                        _ = write_pause.wait() => {},
                        _ = &mut writing => panic!("write must wait after arming its tee registration"),
                    }

                    // Settle the age-rejected fetch while the write-through is in
                    // flight. Its V1 snapshot was already superseded by the write's
                    // mutation guard, so compare_availability returns Ok(false) and
                    // must not bump generations.
                    tokio::join!(pending, fetch_pause.wait());

                    *inner.stat_size_mtime.lock().unwrap() = None;
                    *inner.result_size_mtime.lock().unwrap() = None;
                    *inner.strength.lock().unwrap() = EtagStrength::Strong;
                    tokio::join!(writing, write_pause.wait());

                    assert_eq!(
                        wrapper.last_known_validator(address).await.as_deref(),
                        Some("v2"),
                        "materialize={materialize}, mode={mode}: write-through fallback must publish"
                    );
                    let reads_before = inner.reads.load(Ordering::SeqCst);
                    let ReadResult::Bytes { bytes, .. } =
                        wrapper.read(object.clone(), None).await.unwrap()
                    else {
                        panic!("buffered cache hit");
                    };
                    assert_eq!(bytes, b"wtv2");
                    assert_eq!(
                        inner.reads.load(Ordering::SeqCst),
                        reads_before,
                        "materialize={materialize}, mode={mode}: write-through body must hit"
                    );
                    *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                    let ReadResult::Bytes { bytes, .. } =
                        wrapper.read(object.clone(), None).await.unwrap()
                    else {
                        panic!("buffered outage hit");
                    };
                    assert_eq!(bytes, b"wtv2");
                }
            }
        }

        #[tokio::test]
        async fn age_rejected_reads_do_not_abort_post_publication_streaming_tees() {
            for materialize in [false, true] {
                let (_dir, wrapper, inner, _) =
                    setup_with_root(EtagStrength::Unspecified, test_root());
                let object = request("test:///age-rejected-tee/stream");
                let address = &object.input.address;
                let old = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                *inner.stat_etag.lock().unwrap() = None;
                *inner.result_etag.lock().unwrap() = None;
                *inner.stat_size_mtime.lock().unwrap() = Some((4, old));
                *inner.result_size_mtime.lock().unwrap() = Some((4, old));
                read_body(&wrapper, object.clone()).await;
                let initial = wrapper.last_known_validator(address).await.unwrap();

                // Pause an age-rejected fetch after it snapshots V1.
                let fresh = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
                *inner.stat_size_mtime.lock().unwrap() = Some((4, fresh));
                *inner.result_size_mtime.lock().unwrap() = Some((4, fresh));
                let fetch_pause = Arc::new(tokio::sync::Barrier::new(2));
                if materialize {
                    *inner.before_materialize.lock().unwrap() = Some(fetch_pause.clone());
                } else {
                    *inner.before_read.lock().unwrap() = Some(fetch_pause.clone());
                }
                let pending = async {
                    if materialize {
                        let local = wrapper.materialize(object.clone(), None).await.unwrap();
                        assert_eq!(local.path, inner.source);
                        assert!(local.guard.is_none());
                        assert_eq!(local.info.mtime, Some(fresh));
                    } else {
                        assert_eq!(read_body(&wrapper, object.clone()).await.mtime, Some(fresh));
                    }
                };
                tokio::pin!(pending);
                tokio::select! {
                    _ = fetch_pause.wait() => {},
                    _ = &mut pending => panic!("fetch must wait after the read-start snapshot"),
                }
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some(initial.as_str())
                );

                // Publish V2 so V1's availability row is superseded.
                *inner.stat_size_mtime.lock().unwrap() = None;
                *inner.result_size_mtime.lock().unwrap() = None;
                *inner.strength.lock().unwrap() = EtagStrength::Strong;
                *inner.stat_etag.lock().unwrap() = Some("v2".into());
                *inner.result_etag.lock().unwrap() = Some("v2".into());
                std::fs::write(&inner.source, b"v222").unwrap();
                let ReadResult::Bytes { bytes, .. } =
                    wrapper.read(object.clone(), None).await.unwrap()
                else {
                    panic!("expected buffered V2 read");
                };
                assert_eq!(bytes, b"v222");
                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some("v2")
                );

                // Start a streaming read for V3 so tee_into_cache arms ReadGuard
                // (superseding V2) and TeeRegistration, then stage the body chunk
                // before EOF.
                *inner.stat_etag.lock().unwrap() = Some("v3".into());
                *inner.result_etag.lock().unwrap() = Some("v3".into());
                std::fs::write(&inner.source, b"v333").unwrap();
                let ReadResult::Stream { mut stream, .. } = wrapper
                    .read(
                        Request::new(ReadRequest {
                            address: address.clone(),
                            options: ReadOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap()
                else {
                    panic!("expected streaming tee");
                };
                let chunk = futures::StreamExt::next(&mut stream)
                    .await
                    .expect("body chunk")
                    .expect("chunk ok");
                assert_eq!(&chunk[..], b"v333");

                // Let the age-rejected fetch settle against stale snapshot V1
                // before the tee reaches EOF.
                *inner.strength.lock().unwrap() = EtagStrength::Unspecified;
                *inner.stat_etag.lock().unwrap() = None;
                *inner.result_etag.lock().unwrap() = None;
                *inner.stat_size_mtime.lock().unwrap() = Some((4, fresh));
                *inner.result_size_mtime.lock().unwrap() = Some((4, fresh));
                std::fs::write(&inner.source, b"body").unwrap();
                tokio::join!(pending, fetch_pause.wait());

                // Complete the tee at EOF: without an erroneous generation bump,
                // V3 commits and publishes instead of dropping ReadGuard.
                assert!(futures::StreamExt::next(&mut stream).await.is_none());
                drop(stream);

                *inner.stat_size_mtime.lock().unwrap() = None;
                *inner.result_size_mtime.lock().unwrap() = None;
                *inner.strength.lock().unwrap() = EtagStrength::Strong;
                *inner.stat_etag.lock().unwrap() = Some("v3".into());
                *inner.result_etag.lock().unwrap() = Some("v3".into());
                std::fs::write(&inner.source, b"v333").unwrap();

                assert_eq!(
                    wrapper.last_known_validator(address).await.as_deref(),
                    Some("v3"),
                    "materialize={materialize}: streaming tee must publish V3 instead of clearing"
                );
                assert!(
                    wrapper
                        .cache
                        .get_entry_async(&wrapper.cache_key(address, "v3"))
                        .await
                        .unwrap()
                        .is_some(),
                    "materialize={materialize}: V3 body must be committed"
                );
                let reads_before = inner.reads.load(Ordering::SeqCst);
                let ReadResult::Bytes { bytes, .. } =
                    wrapper.read(object.clone(), None).await.unwrap()
                else {
                    panic!("buffered V3 cache hit");
                };
                assert_eq!(bytes, b"v333");
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    reads_before,
                    "materialize={materialize}: V3 must serve cache hits"
                );
                *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                let ReadResult::Bytes { bytes, .. } =
                    wrapper.read(object.clone(), None).await.unwrap()
                else {
                    panic!("buffered outage hit");
                };
                assert_eq!(bytes, b"v333");
            }
        }

        #[tokio::test]
        async fn a_tee_read_after_tombstone_publication_keeps_its_fill() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            let object = request("test:///published-clear/stream");
            let address = &object.input.address;
            read_body(&wrapper, object.clone()).await;
            let snapshot = wrapper.snapshot(address).await.unwrap();
            assert_eq!(parse_avail(&snapshot).as_deref(), Some("v1"));

            let key = availability_index_key(&wrapper.partition, address);
            let published = Arc::new(tokio::sync::Notify::new());
            let (release, resume) = std::sync::mpsc::channel();
            let resume = Mutex::new(Some(resume));
            let paused = published.clone();
            wrapper
                .cache
                .set_compare_and_put_seam(Arc::new(move |target, phase| {
                    if target == key
                        && phase == CompareAndPutPhase::Published
                        && let Some(resume) = resume.lock().unwrap().take()
                    {
                        paused.notify_one();
                        resume
                            .recv_timeout(std::time::Duration::from_secs(10))
                            .expect("resume clear");
                    }
                }));
            let clear =
                wrapper.clear_superseded_fallback(address, Some(&snapshot), "rejected", false);
            tokio::pin!(clear);
            tokio::select! {
                _ = published.notified() => {},
                result = &mut clear => panic!("clear did not pause after publication: {result:?}"),
            }
            let tombstone = wrapper.snapshot(address).await.unwrap();
            assert_eq!(tombstone.len(), AVAIL_HEADER_LEN);
            assert_eq!(tombstone[0], AVAIL_VERSION);
            // Observe the exact unlock point, before a new tee can register.
            // Tokio wakes a queued mutex waiter synchronously on release. The
            // old body must already be reclaimed then, or a same-key new fill
            // can publish in the gap and subsequently be deleted by this clear.
            struct InspectUnlock {
                cache: Arc<AvailabilityCache>,
                content_key: String,
                observed: Arc<Mutex<Option<Result<bool>>>>,
            }
            impl std::task::Wake for InspectUnlock {
                fn wake(self: Arc<Self>) {
                    let mut observed = self.observed.lock().unwrap();
                    if observed.is_none() {
                        *observed = Some(self.cache.entry(&self.content_key).map(|e| e.is_some()));
                    }
                }
            }
            let gate = wrapper.generations.lock().unwrap()[address.as_str()]
                .registration_gate
                .clone();
            let observed = Arc::new(Mutex::new(None));
            let content_key = wrapper.cache_key(address, "v1");
            let waker = std::task::Waker::from(Arc::new(InspectUnlock {
                cache: wrapper.cache.clone(),
                content_key: content_key.clone(),
                observed: observed.clone(),
            }));
            let mut context = std::task::Context::from_waker(&waker);
            let probe = tokio::task::unconstrained(gate.lock_owned());
            tokio::pin!(probe);
            assert!(std::future::Future::poll(probe.as_mut(), &mut context).is_pending());

            // Stat sees V2 but a stale CDN still serves the original V1 bytes.
            *inner.stat_etag.lock().unwrap() = Some("v2".into());
            let mut streaming = object.clone();
            streaming.extensions = Default::default();
            let read = wrapper.read(streaming, None);
            tokio::pin!(read);
            // Drive the read through its inner fetch to registration before
            // letting the clear advance. An unfenced read can return already;
            // in either case hold EOF until after the clear completes.
            let early = tokio::select! {
                result = &mut read => Some(result),
                () = async {
                    loop {
                        if wrapper.generations.lock().unwrap().get(address.as_str())
                            .is_some_and(|entry| entry.refcount == 2) { break; }
                        tokio::task::yield_now().await;
                    }
                } => None,
            };
            release.send(()).unwrap();
            assert!(clear.await.unwrap());
            // Release our first queued permit before the real tee can proceed.
            drop(probe.await);
            assert!(
                !observed.lock().unwrap().take().unwrap().unwrap(),
                "content reclaim must precede registration-gate release"
            );
            let ReadResult::Stream { stream, .. } = (match early {
                Some(result) => result,
                None => read.await,
            })
            .unwrap() else {
                panic!("expected streaming tee")
            };
            assert_eq!(buffer_read_stream(stream, None).await.unwrap(), b"body");
            assert_eq!(
                wrapper.last_known_validator(address).await.as_deref(),
                Some("v1")
            );
            assert!(wrapper.cache.entry(&content_key).unwrap().is_some());
            *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
            let reads = inner.reads.load(Ordering::SeqCst);
            let ReadResult::Bytes { bytes, .. } = wrapper.read(object.clone(), None).await.unwrap()
            else {
                panic!("buffered outage hit")
            };
            assert_eq!(bytes, b"body");
            assert_eq!(inner.reads.load(Ordering::SeqCst), reads);
        }

        #[tokio::test]
        async fn age_rejected_reads_preserve_newer_fallback_across_tombstone_staging_errors() {
            use ovstorage_cache::CompareAndPutFaultPoint;

            for materialize in [false, true] {
                for publish_later in [false, true] {
                    for fail_retry in [false, true] {
                        let (dir, wrapper, inner, _) =
                            setup_with_root(EtagStrength::Unspecified, test_root());
                        let object = request("test:///age-rejected-tombstone-error/bytes");
                        let address = &object.input.address;
                        let avail_key = availability_index_key(&wrapper.partition, address);

                        let old =
                            std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
                        *inner.stat_etag.lock().unwrap() = None;
                        *inner.result_etag.lock().unwrap() = None;
                        *inner.stat_size_mtime.lock().unwrap() = Some((4, old));
                        *inner.result_size_mtime.lock().unwrap() = Some((4, old));
                        read_body(&wrapper, object.clone()).await;
                        let v1 = wrapper.last_known_validator(address).await.unwrap();
                        let v1_content = wrapper.cache_key(address, &v1);
                        let v1_row = wrapper
                            .cache
                            .get_entry_async(&avail_key)
                            .await
                            .unwrap()
                            .unwrap()
                            .bytes;

                        // Publish V2 after the tombstone's advisory match, so
                        // only the retry's exact-row comparison can refuse it.
                        let later_row = encode_avail("v2");
                        if publish_later {
                            wrapper
                                .cache
                                .put_validated(
                                    &wrapper.cache_key(address, "v2"),
                                    b"v222",
                                    Some(&strong_record("v2")),
                                )
                                .expect("stage concurrent V2 content");
                            let later_entry = wrapper
                                .cache
                                .put("seam://availability/later", &later_row)
                                .expect("stage concurrent V2 availability row");
                            let side = Mutex::new(
                                rusqlite::Connection::open(
                                    ovstorage_cache::CacheConfig::new(dir.path().join("cache"))
                                        .state_dir()
                                        .join("index.sqlite"),
                                )
                                .expect("side connection opens"),
                            );
                            let seam_key = avail_key.clone();
                            let seam_row = later_row.clone();
                            wrapper.cache.set_compare_and_put_seam(Arc::new(
                                move |target, phase| {
                                    if target == seam_key && phase == CompareAndPutPhase::Observed {
                                        assert_eq!(
                                            side.lock()
                                                .expect("side lock")
                                                .execute(
                                                    "UPDATE entries SET cas_key = ?2, size = ?3 \
                                                     WHERE resolved_target = ?1",
                                                    rusqlite::params![
                                                        target,
                                                        later_entry.cas_key,
                                                        seam_row.len() as u64,
                                                    ],
                                                )
                                                .expect("concurrent V2 row publishes"),
                                            1,
                                        );
                                    }
                                },
                            ));
                        }

                        // Faults are per-cache and leave live staging-owner
                        // and tracked-lock handles in place on every platform.
                        let staging_failures = Arc::new(AtomicUsize::new(0));
                        let fault_staging_failures = Arc::clone(&staging_failures);
                        let fault_key = avail_key.clone();
                        wrapper
                            .cache
                            .set_compare_and_put_fault(Arc::new(move |target, point| {
                                if target != fault_key {
                                    return Ok(());
                                }
                                match point {
                                    CompareAndPutFaultPoint::Stage => {
                                        fault_staging_failures.fetch_add(1, Ordering::SeqCst);
                                        Err(Error::new(
                                            ErrorCode::ResourceExhausted,
                                            "injected tombstone staging failure",
                                        ))
                                    }
                                    CompareAndPutFaultPoint::Remove if fail_retry => {
                                        Err(Error::new(
                                            ErrorCode::PermissionDenied,
                                            "injected exact-delete retry failure",
                                        ))
                                    }
                                    CompareAndPutFaultPoint::Remove => Ok(()),
                                }
                            }));
                        let retry_results = Arc::new(Mutex::new(Vec::new()));
                        let seam_retry_results = Arc::clone(&retry_results);
                        let seam_key = avail_key.clone();
                        wrapper.cache.set_compare_and_remove_seam(Arc::new(
                            move |target, result| {
                                if target == seam_key {
                                    seam_retry_results.lock().unwrap().push(
                                        result.as_ref().copied().map_err(|error| error.code()),
                                    );
                                }
                            },
                        ));

                        let (registration, start_generation) =
                            TeeRegistration::register(wrapper.generations.clone(), address).await;
                        let fresh =
                            std::time::SystemTime::now() + std::time::Duration::from_secs(60);
                        *inner.stat_size_mtime.lock().unwrap() = Some((4, fresh));
                        *inner.result_size_mtime.lock().unwrap() = Some((4, fresh));
                        if materialize {
                            let local = wrapper.materialize(object.clone(), None).await.unwrap();
                            assert_eq!(local.info.mtime, Some(fresh));
                        } else {
                            assert_eq!(
                                read_body(&wrapper, object.clone()).await.mtime,
                                Some(fresh)
                            );
                        }

                        let case = format!(
                            "materialize={materialize}, publish_later={publish_later}, fail_retry={fail_retry}"
                        );
                        assert_eq!(staging_failures.load(Ordering::SeqCst), 1, "{case}");
                        let expected_retry = if fail_retry {
                            Err(ErrorCode::PermissionDenied)
                        } else {
                            Ok(!publish_later)
                        };
                        assert_eq!(
                            *retry_results.lock().unwrap(),
                            vec![expected_retry],
                            "{case}"
                        );

                        wrapper.cache.set_compare_and_put_seam(Arc::new(|_, _| {}));
                        wrapper
                            .cache
                            .set_compare_and_put_fault(Arc::new(|_, _| Ok(())));
                        wrapper
                            .cache
                            .set_compare_and_remove_seam(Arc::new(|_, _| {}));

                        let cleared = !publish_later && !fail_retry;
                        assert_eq!(
                            registration.current(),
                            start_generation + u64::from(cleared),
                            "{case}: only a successful exact-delete retry bumps generations"
                        );
                        let expected_row = if publish_later {
                            Some(later_row)
                        } else if cleared {
                            None
                        } else {
                            Some(v1_row)
                        };
                        assert_eq!(
                            wrapper
                                .cache
                                .get_entry_async(&avail_key)
                                .await
                                .unwrap()
                                .map(|o| o.bytes),
                            expected_row,
                            "{case}: refusal or error preserves the exact row; success deletes it"
                        );
                        assert_eq!(
                            wrapper
                                .cache
                                .get_entry_async(&v1_content)
                                .await
                                .unwrap()
                                .map(|o| o.bytes),
                            (!cleared).then(|| b"body".to_vec()),
                            "{case}: only a successful exact-delete retry reclaims V1 content"
                        );
                        let expected_validator = if publish_later {
                            Some("v2")
                        } else if cleared {
                            None
                        } else {
                            Some(v1.as_str())
                        };
                        assert_eq!(
                            wrapper.last_known_validator(address).await.as_deref(),
                            expected_validator,
                            "{case}"
                        );
                        if publish_later {
                            assert_eq!(
                                wrapper
                                    .cache
                                    .get_entry_async(&wrapper.cache_key(address, "v2"))
                                    .await
                                    .unwrap()
                                    .unwrap()
                                    .bytes,
                                b"v222",
                                "{case}: concurrent V2 content survives"
                            );
                        }
                        if !cleared {
                            *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                            let ReadResult::Bytes { bytes, .. } =
                                wrapper.read(object.clone(), None).await.unwrap()
                            else {
                                panic!("buffered outage hit");
                            };
                            assert_eq!(
                                bytes,
                                if publish_later { b"v222" } else { b"body" },
                                "{case}"
                            );
                        }
                    }
                }
            }
        }

        #[tokio::test]
        async fn implicit_size_mtime_fills_enforce_http_date_and_local_wall_clock_age_guards() {
            // RFC 9110 §8.8.2.2: HTTP responses with Date require Date - Last-Modified >= 60 s.
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Unspecified, test_root());
            *inner.stat_etag.lock().unwrap() = None;
            *inner.result_etag.lock().unwrap() = None;
            let base = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            *inner.stat_size_mtime.lock().unwrap() = Some((4, base));
            *inner.result_size_mtime.lock().unwrap() = Some((4, base));

            let object = request("test:///http-age/bytes");
            for bad_date in [
                httpdate::fmt_http_date(base + std::time::Duration::from_secs(59)),
                "not-an-http-date".to_string(),
                String::from_utf8_lossy(b"\xff").into_owned(),
            ] {
                *inner.result_system_metadata.lock().unwrap() =
                    Some(HashMap::from([("date".into(), bad_date)]));
                let reads_before = inner.reads.load(Ordering::SeqCst);
                read_body(&wrapper, object.clone()).await;
                read_body(&wrapper, object.clone()).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    reads_before + 2,
                    "HTTP Date < Last-Modified + 60s or malformed Date must not fill"
                );
                assert!(
                    wrapper.fill_skip_warnings.lock().unwrap().is_empty(),
                    "age-guarded skips must not emit broken-route warnings"
                );
                assert_eq!(
                    wrapper.last_known_validator(&object.input.address).await,
                    None
                );
            }

            // At exactly 60 s, the implicit fill succeeds and the second read hits.
            *inner.result_system_metadata.lock().unwrap() = Some(HashMap::from([(
                "Date".into(),
                httpdate::fmt_http_date(base + std::time::Duration::from_secs(60)),
            )]));
            let reads_before = inner.reads.load(Ordering::SeqCst);
            read_body(&wrapper, object.clone()).await;
            read_body(&wrapper, object.clone()).await;
            assert_eq!(inner.reads.load(Ordering::SeqCst), reads_before + 1);

            // Local/non-HTTP routes (no Date): require read_started_at - floored_mtime >= 2 s.
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Unspecified, test_root());
            *inner.stat_etag.lock().unwrap() = None;
            *inner.result_etag.lock().unwrap() = None;
            let local_obj = request("test:///local-age/bytes");

            // Aged mtime (>= 2 s before now) fills and hits.
            let aged = std::time::SystemTime::now() - std::time::Duration::from_secs(5);
            *inner.stat_size_mtime.lock().unwrap() = Some((4, aged));
            *inner.result_size_mtime.lock().unwrap() = Some((4, aged));
            read_body(&wrapper, local_obj.clone()).await;
            read_body(&wrapper, local_obj.clone()).await;
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1);
            assert!(
                wrapper
                    .last_known_validator(&local_obj.input.address)
                    .await
                    .is_some()
            );

            // Future-dated overwrite: skips fill and clears the superseded fallback row.
            let fresh = std::time::SystemTime::now() + std::time::Duration::from_secs(60);
            *inner.stat_size_mtime.lock().unwrap() = Some((4, fresh));
            *inner.result_size_mtime.lock().unwrap() = Some((4, fresh));
            read_body(&wrapper, local_obj.clone()).await;
            read_body(&wrapper, local_obj.clone()).await;
            assert_eq!(inner.reads.load(Ordering::SeqCst), 3);
            assert_eq!(
                wrapper.last_known_validator(&local_obj.input.address).await,
                None,
                "a fresh uncached overwrite must clear any superseded availability fallback"
            );
            assert!(wrapper.fill_skip_warnings.lock().unwrap().is_empty());
        }

        /// The `(etag, strength)` a validator kind's hits report, and the
        /// fixture serving that kind with `mtime` and a `Date` a minute later.
        fn recorded_fixture(
            kind: &str,
            mtime: std::time::SystemTime,
        ) -> (
            tempfile::TempDir,
            ByteCacheWrapper,
            Arc<InPlaceInner>,
            Option<&'static str>,
            EtagStrength,
        ) {
            let (strength, etag) = match kind {
                "strong" => (EtagStrength::Strong, Some("v1")),
                "weak" => (EtagStrength::Weak, Some("v1")),
                "implicit" => (EtagStrength::Unspecified, None),
                other => panic!("unknown validator kind {other}"),
            };
            let (dir, wrapper, inner, _) = setup_with_root(strength, test_root());
            *inner.stat_etag.lock().unwrap() = etag.map(Into::into);
            *inner.result_etag.lock().unwrap() = etag.map(Into::into);
            *inner.stat_size_mtime.lock().unwrap() = Some((4, mtime));
            *inner.result_size_mtime.lock().unwrap() = Some((4, mtime));
            *inner.result_system_metadata.lock().unwrap() = Some(HashMap::from([(
                "Date".into(),
                httpdate::fmt_http_date(mtime + std::time::Duration::from_secs(60)),
            )]));
            (dir, wrapper, inner, etag, strength)
        }

        fn streaming(url: &str) -> Request<ReadRequest> {
            Request::new(ReadRequest {
                address: Url::parse(url).unwrap(),
                options: ReadOptions::default(),
            })
        }

        /// The connection to `wrapper`'s index, for tests that write rows the
        /// way another build would.
        fn index_connection(wrapper: &ByteCacheWrapper) -> rusqlite::Connection {
            rusqlite::Connection::open(
                wrapper
                    .cache
                    .status()
                    .unwrap()
                    .state_dir
                    .join("index.sqlite"),
            )
            .unwrap()
        }

        /// Every hit reports the validator its fill recorded with the row: an
        /// etag with its strength, the size, and the mtime to the nanosecond,
        /// for strong, weak and implicit `size+mtime` keys alike. The paths:
        /// the buffered hit, the leased delegate a streaming caller gets,
        /// `materialize`, the last-known-validator fallback when the stat
        /// fails (no stat, so only the row's record speaks), and, for a strong
        /// key, a ranged hit.
        #[tokio::test]
        async fn hits_report_the_validator_their_fill_recorded_on_every_path() {
            // 100 ns short of the next second (Windows clocks count in 100 ns
            // ticks): the key names the floored second, and only the recorded
            // validator carries the rest.
            let modified =
                std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 999_999_900);
            for kind in ["strong", "weak", "implicit"] {
                let expect = |info: &ObjectInfo, etag: Option<&str>, strength, path: &str| {
                    assert_eq!(
                        (
                            info.etag.as_deref(),
                            info.etag_strength,
                            info.size,
                            info.mtime
                        ),
                        (etag, strength, Some(4), Some(modified)),
                        "{kind} {path}"
                    );
                };

                let (_dir, wrapper, inner, etag, strength) = recorded_fixture(kind, modified);
                let object = request(&format!("test:///{kind}/bytes"));
                read_body(&wrapper, object.clone()).await;
                let hit = read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    1,
                    "{kind}: buffered hit"
                );
                expect(&hit, etag, strength, "buffered hit");

                let (_dir, wrapper, inner, etag, strength) = recorded_fixture(kind, modified);
                let url = format!("test:///{kind}/delegate");
                read_body(&wrapper, request(&url)).await;
                let ReadResult::LocalDelegate(local) =
                    wrapper.read(streaming(&url), None).await.unwrap()
                else {
                    panic!("{kind}: a streaming whole-object hit answers with a delegate");
                };
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    1,
                    "{kind}: delegate hit"
                );
                assert_ne!(local.path, inner.source, "{kind}: served from the cache");
                expect(&local.info, etag, strength, "delegate hit");

                // The second call's stat fails, so the hit reports what the
                // spool recorded, not the stat's mtime.
                let (_dir, wrapper, inner, etag, strength) = recorded_fixture(kind, modified);
                for attempt in 0..2 {
                    if attempt == 1 {
                        *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                    }
                    let local = wrapper
                        .materialize(request(&format!("test:///{kind}/materialize")), None)
                        .await
                        .unwrap();
                    expect(&local.info, etag, strength, "materialize");
                }
                assert_eq!(
                    inner.materializes.load(Ordering::SeqCst),
                    1,
                    "{kind}: materialize hit"
                );

                let (_dir, wrapper, inner, etag, strength) = recorded_fixture(kind, modified);
                let object = request(&format!("test:///{kind}/outage"));
                read_body(&wrapper, object.clone()).await;
                *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                let fallback = read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    1,
                    "{kind}: fallback hit"
                );
                expect(&fallback, etag, strength, "outage fallback");

                if kind == "strong" {
                    let (_dir, wrapper, inner, etag, strength) = recorded_fixture(kind, modified);
                    let url = format!("test:///{kind}/range");
                    read_body(&wrapper, request(&url)).await;
                    let mut ranged = request(&url);
                    ranged.input.options.range = Some(ByteRange {
                        start: 1,
                        end_inclusive: Some(2),
                    });
                    let ReadResult::Bytes { bytes, info } =
                        wrapper.read(ranged, None).await.unwrap()
                    else {
                        panic!("a buffered ranged hit answers with bytes");
                    };
                    assert_eq!(bytes, b"od");
                    assert_eq!(inner.reads.load(Ordering::SeqCst), 1, "ranged hit");
                    expect(&info, etag, strength, "ranged hit");
                }
            }
        }

        /// Under a strong etag, a stat that derives the row's key describes
        /// the same bytes, and its mtime is the backend's current one: a pin
        /// taken from that stat matches the hit after a touch that kept the
        /// etag. Without a stat the hit reports the mtime the row recorded.
        #[tokio::test]
        async fn a_stat_that_derives_the_key_supplies_the_hits_mtime() {
            let filled = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            let touched = filled + std::time::Duration::from_secs(30);
            let (_dir, wrapper, inner, _, _) = recorded_fixture("strong", filled);
            let object = request("test:///touched");
            read_body(&wrapper, object.clone()).await;
            *inner.stat_size_mtime.lock().unwrap() = Some((4, touched));
            assert_eq!(
                read_body(&wrapper, object.clone()).await.mtime,
                Some(touched)
            );
            *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
            assert_eq!(read_body(&wrapper, object).await.mtime, Some(filled));
            assert_eq!(inner.reads.load(Ordering::SeqCst), 1, "both reads hit");
        }

        /// Under a weak etag or an implicit key, a stat that derives the row's
        /// key with another mtime does not prove the bytes unchanged: a weak
        /// etag can survive a same-size rewrite, and an implicit key keeps
        /// only the whole second. The row is a miss, the read refills it from
        /// the new revision, and the next read hits with the new mtime. A
        /// recorded whole second is not contradicted by a stat that adds a
        /// sub-second part within it, as a redirected HTTP read's
        /// `Last-Modified` beside a millisecond stat: that row hits, reporting
        /// what it recorded.
        #[tokio::test]
        async fn a_weak_or_implicit_row_whose_mtime_the_stat_contradicts_is_a_miss() {
            let filled =
                std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 250_000_000);
            for (kind, rewritten) in [
                ("weak", filled + std::time::Duration::from_secs(30)),
                // The same whole second, so the same implicit key.
                ("implicit", filled + std::time::Duration::from_millis(500)),
            ] {
                let (_dir, wrapper, inner, _, _) = recorded_fixture(kind, filled);
                let object = request(&format!("test:///{kind}/rewritten"));
                read_body(&wrapper, object.clone()).await;
                *inner.stat_size_mtime.lock().unwrap() = Some((4, rewritten));
                *inner.result_size_mtime.lock().unwrap() = Some((4, rewritten));
                let refilled = read_body(&wrapper, object.clone()).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    2,
                    "{kind}: the row missed"
                );
                assert_eq!(refilled.mtime, Some(rewritten), "{kind}");
                let hit = read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    2,
                    "{kind}: the refill hits"
                );
                assert_eq!(hit.mtime, Some(rewritten), "{kind}");
            }

            let second = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            for kind in ["weak", "implicit"] {
                let (_dir, wrapper, inner, _, _) = recorded_fixture(kind, second);
                let object = request(&format!("test:///{kind}/precision"));
                read_body(&wrapper, object.clone()).await;
                *inner.stat_size_mtime.lock().unwrap() =
                    Some((4, second + std::time::Duration::from_millis(250)));
                let hit = read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    1,
                    "{kind}: the row hits"
                );
                assert_eq!(hit.mtime, Some(second), "{kind}: the recorded mtime");
            }
        }

        #[test]
        fn mtimes_contradict_only_at_the_precision_both_carry() {
            const S: i64 = 1_000_000_000;
            for (recorded, observed, contradict) in [
                (5 * S, 5 * S, false),
                (5 * S, 5 * S + 250_000_000, false),
                (5 * S + 250_000_000, 5 * S, false),
                (5 * S + 250_000_000, 5 * S + 250_000_000, false),
                (5 * S + 250_000_000, 5 * S + 750_000_000, true),
                (5 * S, 6 * S, true),
                (5 * S + 999_999_900, 6 * S, true),
                (-S / 2, -S / 4, true),
                (-S, -S / 2, false),
                (-S / 2, 0, true),
            ] {
                assert_eq!(
                    mtimes_contradict(recorded, observed),
                    contradict,
                    "{recorded} vs {observed}"
                );
            }
        }

        /// An object whose mtime an `i64` of nanoseconds cannot hold is not
        /// filled under a weak etag or an implicit key, but the stat and the
        /// result still name its key, so a read or `materialize` of it
        /// retires the fallback of the revision cached before: a later outage
        /// does not serve that superseded body. The weak revision carries
        /// another etag; a rewrite that keeps the etag is
        /// `a_refused_refill_of_a_contradicted_row_retires_its_fallback`.
        #[tokio::test]
        async fn an_unrecordable_mtime_still_retires_the_superseded_fallback() {
            let filled = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            let far = std::time::UNIX_EPOCH + std::time::Duration::from_secs(300 * 366 * 86_400);
            for (kind, materialize) in [
                ("implicit", false),
                ("implicit", true),
                ("weak", false),
                ("weak", true),
            ] {
                let (_dir, wrapper, inner, _, _) = recorded_fixture(kind, filled);
                let object = request(&format!("test:///far/{kind}/{materialize}"));
                let address = object.input.address.clone();
                read_body(&wrapper, object.clone()).await;
                assert!(wrapper.last_known_validator(&address).await.is_some());

                if kind == "weak" {
                    *inner.stat_etag.lock().unwrap() = Some("v2".into());
                    *inner.result_etag.lock().unwrap() = Some("v2".into());
                }
                *inner.stat_size_mtime.lock().unwrap() = Some((4, far));
                *inner.result_size_mtime.lock().unwrap() = Some((4, far));
                *inner.result_system_metadata.lock().unwrap() = Some(HashMap::from([(
                    "Date".into(),
                    httpdate::fmt_http_date(far + std::time::Duration::from_secs(60)),
                )]));
                if materialize {
                    wrapper.materialize(object.clone(), None).await.unwrap();
                } else {
                    read_body(&wrapper, object.clone()).await;
                }
                assert_eq!(
                    wrapper.last_known_validator(&address).await,
                    None,
                    "{kind} materialize={materialize}: the superseded fallback is retired"
                );
                let before = inner.reads.load(Ordering::SeqCst);
                read_body(&wrapper, object.clone()).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    before + 1,
                    "{kind} materialize={materialize}: the revision was not filled"
                );

                *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                let before = inner.reads.load(Ordering::SeqCst);
                read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    before + 1,
                    "{kind} materialize={materialize}: the outage read goes to the backend"
                );
            }
        }

        /// A rewrite that keeps a weak or implicit row's key while its stat
        /// contradicts the row's recorded mtime, and whose refill is refused,
        /// retires the row's fallback on the read and `materialize` paths: a
        /// later outage does not serve the earlier body under the unchanged
        /// key. The implicit rewrite lands in the same second at the same
        /// size, and its fill is refused for an unparsable `Date`; the weak
        /// rewrite keeps its etag, and its fill is refused for an mtime its
        /// row could not record.
        #[tokio::test]
        async fn a_refused_refill_of_a_contradicted_row_retires_its_fallback() {
            let filled =
                std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 250_000_000);
            let far = std::time::UNIX_EPOCH + std::time::Duration::from_secs(300 * 366 * 86_400);
            for (kind, rewritten) in [
                ("implicit", filled + std::time::Duration::from_millis(500)),
                ("weak", far),
            ] {
                for materialize in [false, true] {
                    let (_dir, wrapper, inner, _, _) = recorded_fixture(kind, filled);
                    let object = request(&format!("test:///{kind}/refused/{materialize}"));
                    let address = object.input.address.clone();
                    read_body(&wrapper, object.clone()).await;
                    let recorded = wrapper.last_known_validator(&address).await;
                    assert!(recorded.is_some(), "{kind}: the first read fills");

                    *inner.stat_size_mtime.lock().unwrap() = Some((4, rewritten));
                    *inner.result_size_mtime.lock().unwrap() = Some((4, rewritten));
                    *inner.result_system_metadata.lock().unwrap() =
                        Some(HashMap::from([("Date".into(), "not a date".into())]));
                    let rewrite = ObjectInfo {
                        etag: inner.result_etag.lock().unwrap().clone(),
                        etag_strength: *inner.strength.lock().unwrap(),
                        size: Some(4),
                        mtime: Some(rewritten),
                        ..cached_object_info(address.clone(), 4, None)
                    };
                    assert_eq!(
                        ProvenValidator::whole(&rewrite).map(|proof| proof.key),
                        recorded,
                        "{kind}: the rewrite keeps the key"
                    );
                    if materialize {
                        wrapper.materialize(object.clone(), None).await.unwrap();
                    } else {
                        let before = inner.reads.load(Ordering::SeqCst);
                        read_body(&wrapper, object.clone()).await;
                        assert_eq!(
                            inner.reads.load(Ordering::SeqCst),
                            before + 1,
                            "{kind}: the contradicted row missed"
                        );
                    }
                    assert_eq!(
                        wrapper.last_known_validator(&address).await,
                        None,
                        "{kind} materialize={materialize}: the fallback is retired"
                    );

                    *inner.next_stat_error.lock().unwrap() = Some(ErrorCode::Transient);
                    let before = inner.reads.load(Ordering::SeqCst);
                    read_body(&wrapper, object).await;
                    assert_eq!(
                        inner.reads.load(Ordering::SeqCst),
                        before + 1,
                        "{kind} materialize={materialize}: the outage read goes to the backend"
                    );
                }
            }
        }

        /// A row that records no validator, as a build without the columns
        /// leaves it, is a miss. The refill replaces it in place through the
        /// target's upsert: still one row naming one blob, counted once in
        /// the byte total, and the next read hits with the recorded mtime.
        #[tokio::test]
        async fn a_row_without_a_recorded_validator_is_a_miss_and_its_refill_records_one() {
            let modified =
                std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 250_000_000);
            for kind in ["strong", "weak", "implicit"] {
                let (_dir, wrapper, inner, _, _) = recorded_fixture(kind, modified);
                let object = request(&format!("test:///{kind}/older-writer"));
                read_body(&wrapper, object.clone()).await;
                let conn = index_connection(&wrapper);
                let cas_key: String = conn
                    .query_row(
                        "SELECT cas_key FROM entries WHERE etag_strength IS NOT NULL",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap();
                let cleared = conn
                    .execute(
                        "UPDATE entries SET etag = NULL, etag_strength = NULL, mtime_ns = NULL \
                         WHERE etag_strength IS NOT NULL",
                        [],
                    )
                    .unwrap();
                assert_eq!(cleared, 1, "{kind}: the fill wrote one recorded row");

                let refilled = read_body(&wrapper, object.clone()).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    2,
                    "{kind}: the row missed"
                );
                assert_eq!(refilled.mtime, Some(modified), "{kind}");
                let hit = read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    2,
                    "{kind}: the refill hits"
                );
                assert_eq!(hit.mtime, Some(modified), "{kind}");

                let (rows, recorded, blobs, total): (i64, i64, i64, i64) = conn
                    .query_row(
                        "SELECT (SELECT COUNT(*) FROM entries WHERE cas_key = ?1), \
                                (SELECT COUNT(*) FROM entries \
                                 WHERE cas_key = ?1 AND etag_strength IS NOT NULL), \
                                (SELECT COUNT(*) FROM cache_entries WHERE cas_key = ?1), \
                                (SELECT bytes FROM entries_total) \
                                - (SELECT COALESCE(SUM(size), 0) FROM entries)",
                        [&cas_key],
                        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
                    )
                    .unwrap();
                assert_eq!(
                    (rows, recorded, blobs, total),
                    (1, 1, 1, 0),
                    "{kind}: one recorded row, one blob, the byte total unchanged"
                );
            }
        }

        /// A row whose record does not derive the key it is stored under
        /// cannot say what it holds, so it is a miss and the read refills it:
        /// another etag, another strength, or an mtime in another second.
        #[tokio::test]
        async fn a_row_whose_record_disagrees_with_its_key_is_a_miss() {
            let modified = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            for (kind, tamper) in [
                (
                    "strong",
                    "UPDATE entries SET etag = 'v2' WHERE etag_strength = 'strong'",
                ),
                (
                    "weak",
                    "UPDATE entries SET etag_strength = 'strong' WHERE etag_strength = 'weak'",
                ),
                (
                    "implicit",
                    "UPDATE entries SET mtime_ns = mtime_ns + 1000000000 \
                     WHERE etag_strength = 'none'",
                ),
            ] {
                let (_dir, wrapper, inner, _, _) = recorded_fixture(kind, modified);
                let object = request(&format!("test:///{kind}/tampered"));
                read_body(&wrapper, object.clone()).await;
                assert_eq!(
                    index_connection(&wrapper).execute(tamper, []).unwrap(),
                    1,
                    "{kind}"
                );
                let refilled = read_body(&wrapper, object.clone()).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    2,
                    "{kind}: the row missed"
                );
                assert_eq!(refilled.mtime, Some(modified), "{kind}");
                read_body(&wrapper, object).await;
                assert_eq!(
                    inner.reads.load(Ordering::SeqCst),
                    2,
                    "{kind}: the refill hits"
                );
            }
        }

        /// The recorded mtime round-trips exactly on both sides of the epoch,
        /// and the key it derives floors toward negative infinity. The cases
        /// are multiples of 100 ns, which every platform's clock holds;
        /// single nanoseconds are checked where the clock counts them. An
        /// mtime an `i64` of nanoseconds cannot hold still derives its key,
        /// but records no mtime, so it is not filled.
        #[test]
        fn recorded_mtimes_round_trip_and_derive_the_floored_key() {
            let address = Url::parse("test:///o").unwrap();
            let implicit = |mtime| ObjectInfo {
                size: Some(4),
                mtime: Some(mtime),
                ..cached_object_info(address.clone(), 4, None)
            };
            let mut cases = vec![
                (
                    std::time::UNIX_EPOCH + std::time::Duration::new(1_700_000_000, 999_999_900),
                    1_700_000_000_999_999_900_i64,
                    1_700_000_000_i64,
                ),
                (std::time::UNIX_EPOCH, 0, 0),
                (
                    std::time::UNIX_EPOCH - std::time::Duration::from_nanos(100),
                    -100,
                    -1,
                ),
                (
                    std::time::UNIX_EPOCH - std::time::Duration::from_millis(1_500),
                    -1_500_000_000,
                    -2,
                ),
            ];
            if cfg!(not(windows)) {
                cases.extend([
                    (
                        std::time::UNIX_EPOCH
                            + std::time::Duration::new(1_700_000_000, 999_999_999),
                        1_700_000_000_999_999_999_i64,
                        1_700_000_000_i64,
                    ),
                    (
                        std::time::UNIX_EPOCH - std::time::Duration::from_nanos(1),
                        -1,
                        -1,
                    ),
                ]);
            }
            for (mtime, ns, second) in cases {
                assert_eq!(mtime_ns(mtime), Some(ns));
                assert_eq!(mtime_from_ns(ns), Some(mtime));
                let proof = ProvenValidator::whole(&implicit(mtime)).unwrap();
                assert_eq!(proof.key, format!("\0M4:{second}"));
                assert_eq!(proof.stored.mtime_ns, Some(ns));
                let entry = ByteCacheEntry {
                    resolved_target: String::new(),
                    cas_key: String::new(),
                    size: 4,
                    path: PathBuf::new(),
                    validator: Some(proof.stored.clone()),
                };
                let hit = hit_info(address.clone(), &entry, &proof.key, None).unwrap();
                assert_eq!((hit.size, hit.mtime), (Some(4), Some(mtime)));
            }
            let far = std::time::UNIX_EPOCH + std::time::Duration::from_secs(300 * 366 * 86_400);
            assert_eq!(mtime_ns(far), None);
            let observed = ProvenValidator::whole(&implicit(far)).expect("the key is derived");
            assert_eq!(observed.stored.mtime_ns, None);
            let aged = ObjectInfo {
                system_metadata: Some(HashMap::from([(
                    "Date".into(),
                    httpdate::fmt_http_date(far + std::time::Duration::from_secs(60)),
                )])),
                ..implicit(far)
            };
            assert!(ProvenValidator::whole_for_fill(&aged, far).is_none());
            let recordable = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
            let aged = ObjectInfo {
                system_metadata: Some(HashMap::from([(
                    "Date".into(),
                    httpdate::fmt_http_date(recordable + std::time::Duration::from_secs(60)),
                )])),
                ..implicit(recordable)
            };
            assert!(ProvenValidator::whole_for_fill(&aged, recordable).is_some());

            // A weak hit reports only the recorded mtime, so a weak result
            // whose mtime cannot be recorded is not filled either; a strong
            // hit takes a key-deriving stat's mtime, so a strong one is.
            for (strength, fills) in [(EtagStrength::Weak, false), (EtagStrength::Strong, true)] {
                let tagged = ObjectInfo {
                    etag: Some("v1".into()),
                    etag_strength: strength,
                    ..implicit(far)
                };
                let observed = ProvenValidator::whole(&tagged).expect("the key is derived");
                assert_eq!(observed.stored.mtime_ns, None, "{strength:?}");
                assert_eq!(
                    ProvenValidator::whole_for_fill(&tagged, far).is_some(),
                    fills,
                    "{strength:?}"
                );
                let recordable_tagged = ObjectInfo {
                    mtime: Some(recordable),
                    ..tagged
                };
                assert!(
                    ProvenValidator::whole_for_fill(&recordable_tagged, recordable).is_some(),
                    "{strength:?}"
                );
            }
        }

        fn routed_root(root: &str, reads_in_place: bool) -> RootInfo {
            RootInfo {
                root: Url::parse(root).unwrap(),
                reads_in_place,
                ..test_root()
            }
        }

        /// An async-only inner layer whose route table is `roots`.
        fn setup_with_route_table(
            roots: Vec<RootInfo>,
        ) -> (
            tempfile::TempDir,
            ByteCacheWrapper,
            Arc<InPlaceInner>,
            Arc<CountingObserver>,
        ) {
            let (dir, wrapper, inner, observer) =
                setup_with_root(EtagStrength::Strong, test_root());
            inner.force_async_root_info.store(true, Ordering::SeqCst);
            *inner.route_table.lock().unwrap() = Some(roots);
            (dir, wrapper, inner, observer)
        }

        /// Reads and materializes an in-place address twice, asserting that no
        /// access stats, touches the cache index, queries the root, or stores
        /// anything.
        async fn assert_forwarded_in_place(
            wrapper: &ByteCacheWrapper,
            inner: &InPlaceInner,
            url: &str,
        ) {
            let stats = inner.stats.load(Ordering::SeqCst);
            let queries = inner.root_queries.load(Ordering::SeqCst);
            let index = wrapper.cache.index_acquisitions();
            for _ in 0..2 {
                read_body(wrapper, request(url)).await;
                let local = wrapper.materialize(request(url), None).await.unwrap();
                assert_eq!(
                    local.path, inner.source,
                    "{url}: materialize must stay in place"
                );
            }
            assert_eq!(inner.stats.load(Ordering::SeqCst), stats, "{url}: no stat");
            assert_eq!(
                wrapper.cache.index_acquisitions(),
                index,
                "{url}: no index access"
            );
            assert_eq!(
                inner.root_queries.load(Ordering::SeqCst),
                queries,
                "{url}: the root table answers locality"
            );
            let address = Url::parse(url).unwrap();
            assert!(
                !wrapper
                    .cache
                    .has_any_with_prefix(&wrapper.cache_key(&address, ""))
                    .unwrap(),
                "{url}: an in-place route copies nothing"
            );
        }

        /// Reads a remote address twice and asserts that it is cached: the
        /// second read is a hit.
        async fn assert_cached_remote(wrapper: &ByteCacheWrapper, inner: &InPlaceInner, url: &str) {
            read_body(wrapper, request(url)).await;
            let reads = inner.reads.load(Ordering::SeqCst);
            read_body(wrapper, request(url)).await;
            assert_eq!(
                inner.reads.load(Ordering::SeqCst),
                reads,
                "{url}: a remote route is served from the cache"
            );
            let address = Url::parse(url).unwrap();
            assert!(
                wrapper
                    .cache
                    .has_any_with_prefix(&wrapper.cache_key(&address, ""))
                    .unwrap(),
                "{url}: a remote route fills"
            );
        }

        #[tokio::test]
        async fn async_only_locality_follows_the_selected_root_in_mixed_parent_child_routes() {
            const PARENT: &str = "test:///scene/parent/bytes";
            const CHILD: &str = "test:///scene/child/object/bytes";
            for parent_in_place in [true, false] {
                for parent_first in [true, false] {
                    let (_dir, wrapper, inner, _) = setup_with_route_table(vec![
                        routed_root("test:///", parent_in_place),
                        routed_root("test:///scene/child/", !parent_in_place),
                    ]);
                    let check = |url: &'static str, in_place: bool| {
                        let wrapper = &wrapper;
                        let inner = &inner;
                        async move {
                            if in_place {
                                assert_forwarded_in_place(wrapper, inner, url).await;
                            } else {
                                assert_cached_remote(wrapper, inner, url).await;
                            }
                        }
                    };
                    if parent_first {
                        check(PARENT, parent_in_place).await;
                        check(CHILD, !parent_in_place).await;
                    } else {
                        check(CHILD, !parent_in_place).await;
                        check(PARENT, parent_in_place).await;
                    }
                    // Repeat in the opposite order: neither answer leaks into
                    // the other route.
                    check(PARENT, parent_in_place).await;
                    check(CHILD, !parent_in_place).await;
                    assert_eq!(inner.root_listings.load(Ordering::SeqCst), 1);
                }
            }
        }

        #[tokio::test]
        async fn async_only_locality_refreshes_its_root_table_on_updates_and_invalidation() {
            let (_dir, wrapper, inner, _) =
                setup_with_route_table(vec![routed_root("test:///", false)]);
            let (updates, stream) = futures::channel::mpsc::unbounded();
            *inner.route_updates.lock().unwrap() = Some(stream);
            for index in 0..5 {
                assert_cached_remote(&wrapper, &inner, &format!("test:///scene/{index}/bytes"))
                    .await;
            }
            assert_eq!(inner.root_listings.load(Ordering::SeqCst), 1);
            // Only route-validator identification asks for a root.
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);

            // A published nested in-place route takes effect from its first
            // access.
            let mounted = routed_root("test:///scene/mounted/", true);
            inner
                .route_table
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .push(mounted.clone());
            updates
                .unbounded_send(Ok(RootInfoChange::Added(vec![mounted])))
                .unwrap();
            assert_forwarded_in_place(&wrapper, &inner, "test:///scene/mounted/a").await;
            assert_eq!(inner.root_listings.load(Ordering::SeqCst), 2);

            // A route the table does not show yet: the snapshot answers false,
            // the unguarded delegate triggers the authoritative query, and the
            // read neither fills nor records a validator. The contradiction
            // retires the snapshot, so the next access asks first.
            inner
                .route_table
                .lock()
                .unwrap()
                .as_mut()
                .unwrap()
                .push(routed_root("test:///scene/unannounced/", true));
            let unannounced = request("test:///scene/unannounced/asset");
            read_body(&wrapper, unannounced.clone()).await;
            assert!(
                !wrapper
                    .cache
                    .has_any_with_prefix(&wrapper.cache_key(&unannounced.input.address, ""))
                    .unwrap()
            );
            assert_eq!(
                wrapper
                    .last_known_validator(&unannounced.input.address)
                    .await,
                None
            );
            let stats = inner.stats.load(Ordering::SeqCst);
            let index = wrapper.cache.index_acquisitions();
            read_body(&wrapper, unannounced).await;
            assert_eq!(inner.stats.load(Ordering::SeqCst), stats);
            assert_eq!(wrapper.cache.index_acquisitions(), index);

            // An invalidation drops the snapshot; the next access lists again.
            *inner.route_table.lock().unwrap() = Some(vec![routed_root("test:///", true)]);
            wrapper.sweep_cached_subtree(&Url::parse("test:///").unwrap(), true);
            assert_forwarded_in_place(&wrapper, &inner, "test:///scene/local").await;
            assert_eq!(inner.root_listings.load(Ordering::SeqCst), 3);
        }

        struct QuietRootStream {
            polled: Option<tokio::sync::oneshot::Sender<()>>,
            dropped: Option<tokio::sync::oneshot::Sender<String>>,
            cleanup: futures::future::BoxFuture<'static, ()>,
        }

        impl futures::Stream for QuietRootStream {
            type Item = Result<RootInfoChange>;

            fn poll_next(
                mut self: std::pin::Pin<&mut Self>,
                cx: &mut std::task::Context<'_>,
            ) -> std::task::Poll<Option<Self::Item>> {
                if let Some(polled) = self.polled.take() {
                    let _ = polled.send(());
                }
                // No root events. Only test-failure cleanup ends this stream;
                // normal teardown must interrupt the foreign next_fn pull.
                self.cleanup.as_mut().poll(cx).map(|()| None)
            }
        }

        impl Drop for QuietRootStream {
            fn drop(&mut self) {
                if let Some(dropped) = self.dropped.take() {
                    let _ = dropped.send(std::thread::current().name().unwrap_or_default().into());
                }
            }
        }

        struct QuietSubscription {
            cancel: Option<CancellationToken>,
            polled: tokio::sync::oneshot::Receiver<()>,
            dropped: tokio::sync::oneshot::Receiver<String>,
            // Unblock the bridge even if a regression makes an assertion fail.
            _cleanup: tokio_util::sync::DropGuard,
        }

        impl QuietSubscription {
            async fn wait_for_poll(&mut self) {
                tokio::time::timeout(std::time::Duration::from_secs(10), &mut self.polled)
                    .await
                    .expect("foreign source must be polled")
                    .unwrap();
            }

            async fn wait_for_drop(&mut self, was_polled: bool) {
                let thread =
                    tokio::time::timeout(std::time::Duration::from_secs(10), &mut self.dropped)
                        .await
                        .expect("quiet foreign subscription must terminate")
                        .unwrap();
                assert!(
                    self.cancel
                        .as_ref()
                        .expect("snapshot owns a cancellation token")
                        .is_cancelled()
                );
                if was_polled {
                    assert_eq!(
                        thread, "ovs-v2-root-update",
                        "the parked bridge reached iterator teardown"
                    );
                }
            }
        }

        struct QuietRoots {
            subscriptions: tokio::sync::mpsc::UnboundedSender<QuietSubscription>,
            gate: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
        }

        #[async_trait::async_trait]
        impl Layer for QuietRoots {
            fn name(&self) -> &str {
                "quiet-roots"
            }
            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor(self.name(), LayerType::Backend, false)
            }
            async fn list_address_roots(
                &self,
                _: &Extensions,
                cancel: Option<CancellationToken>,
            ) -> Result<(RootInfoSnapshot, Option<RootInfoUpdateStream>)> {
                let (polled_tx, polled) = tokio::sync::oneshot::channel();
                let (dropped_tx, dropped) = tokio::sync::oneshot::channel();
                let cleanup = CancellationToken::new();
                let stream = QuietRootStream {
                    polled: Some(polled_tx),
                    dropped: Some(dropped_tx),
                    cleanup: Box::pin(cleanup.clone().cancelled_owned()),
                };
                self.subscriptions
                    .send(QuietSubscription {
                        cancel: cancel.clone(),
                        polled,
                        dropped,
                        _cleanup: cleanup.drop_guard(),
                    })
                    .unwrap_or_else(|_| panic!("test retains subscription receiver"));
                let gate = self.gate.lock().unwrap().take();
                if let Some(gate) = gate {
                    race_cancel(cancel.as_ref(), async {
                        gate.await.unwrap();
                        Ok(())
                    })
                    .await?;
                }
                Ok((
                    RootInfoSnapshot {
                        roots: vec![routed_root("test:///", true)],
                        updates: true,
                    },
                    Some(Box::pin(stream)),
                ))
            }
        }

        fn quiet_foreign_roots() -> (
            Arc<QuietRoots>,
            LayerHandle,
            tokio::sync::mpsc::UnboundedReceiver<QuietSubscription>,
        ) {
            let (subscriptions, receiver) = tokio::sync::mpsc::unbounded_channel();
            let producer = Arc::new(QuietRoots {
                subscriptions,
                gate: Mutex::new(None),
            });
            let handle = ovstorage_plugin::export_handle(producer.clone());
            // SAFETY: export transfers one live reference into the forced-foreign import.
            let foreign = unsafe { ovstorage_plugin::import_handle_force_foreign(handle) }.unwrap();
            (producer, foreign, receiver)
        }

        async fn next_quiet_subscription(
            receiver: &mut tokio::sync::mpsc::UnboundedReceiver<QuietSubscription>,
        ) -> QuietSubscription {
            tokio::time::timeout(std::time::Duration::from_secs(10), receiver.recv())
                .await
                .expect("root listing must start")
                .unwrap()
        }

        #[tokio::test]
        async fn quiet_foreign_snapshot_is_cancelled_on_invalidation_distrust_and_drop() {
            let (cache, _, _dir) = open_observed_cache();
            let (_producer, foreign, mut subscriptions) = quiet_foreign_roots();
            let wrapper = wrapper_with_inner(cache, foreign);
            let object = request("test:///object");
            for discard in ["invalidate", "distrust", "unavailable"] {
                assert_eq!(
                    wrapper.reads_in_place(&object, None).await.unwrap(),
                    (true, false)
                );
                let mut subscription = next_quiet_subscription(&mut subscriptions).await;
                subscription.wait_for_poll().await;
                match discard {
                    "invalidate" => wrapper.invalidate_cached_subtree(&object.input.address),
                    "distrust" => wrapper.in_place_roots.lock().unwrap().distrust(),
                    _ => {
                        let mut table = wrapper.in_place_roots.lock().unwrap();
                        let generation = table.generation;
                        table.unavailable(generation);
                    }
                }
                subscription.wait_for_drop(true).await;
                wrapper.in_place_roots.lock().unwrap().clear();
            }
            assert_eq!(
                wrapper.reads_in_place(&object, None).await.unwrap(),
                (true, false)
            );
            let mut subscription = next_quiet_subscription(&mut subscriptions).await;
            subscription.wait_for_poll().await;
            drop(wrapper);
            subscription.wait_for_drop(true).await;
        }

        #[tokio::test]
        async fn quiet_foreign_snapshot_cancels_superseded_and_rejected_subscriptions() {
            for stale in [false, true] {
                let (cache, _, _dir) = open_observed_cache();
                let (producer, foreign, mut subscriptions) = quiet_foreign_roots();
                let wrapper = Arc::new(wrapper_with_inner(cache, foreign));
                let (release, gate) = tokio::sync::oneshot::channel();
                *producer.gate.lock().unwrap() = Some(gate);
                let first = tokio::spawn({
                    let wrapper = wrapper.clone();
                    async move {
                        wrapper
                            .reads_in_place(&request("test:///object"), None)
                            .await
                    }
                });
                let mut a = next_quiet_subscription(&mut subscriptions).await;
                if stale {
                    wrapper.invalidate_cached_subtree(&Url::parse("test:///").unwrap());
                }
                assert_eq!(
                    wrapper
                        .reads_in_place(&request("test:///object"), None)
                        .await
                        .unwrap(),
                    (true, false)
                );
                let mut b = next_quiet_subscription(&mut subscriptions).await;
                b.wait_for_poll().await;
                release.send(()).unwrap();
                assert_eq!(
                    tokio::time::timeout(std::time::Duration::from_secs(10), first)
                        .await
                        .unwrap()
                        .unwrap()
                        .unwrap(),
                    (true, false)
                );
                if stale {
                    a.wait_for_drop(false).await;
                    assert!(matches!(
                        b.dropped.try_recv(),
                        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                    ));
                    drop(wrapper);
                    b.wait_for_drop(true).await;
                } else {
                    b.wait_for_drop(true).await;
                    a.wait_for_poll().await;
                    assert!(matches!(
                        a.dropped.try_recv(),
                        Err(tokio::sync::oneshot::error::TryRecvError::Empty)
                    ));
                    drop(wrapper);
                    a.wait_for_drop(true).await;
                }
            }
        }

        #[tokio::test]
        async fn quiet_foreign_snapshot_pending_acquisition_cancels_on_caller_exit() {
            for abort in [false, true] {
                let (cache, _, _dir) = open_observed_cache();
                let (producer, foreign, mut subscriptions) = quiet_foreign_roots();
                let wrapper = Arc::new(wrapper_with_inner(cache, foreign));
                let (_release, gate) = tokio::sync::oneshot::channel();
                *producer.gate.lock().unwrap() = Some(gate);
                let caller = CancellationToken::new();
                let first = tokio::spawn({
                    let wrapper = wrapper.clone();
                    let caller = caller.clone();
                    async move {
                        wrapper
                            .reads_in_place(&request("test:///object"), Some(caller))
                            .await
                    }
                });
                let mut subscription = next_quiet_subscription(&mut subscriptions).await;
                if abort {
                    first.abort();
                    assert!(first.await.unwrap_err().is_cancelled());
                } else {
                    caller.cancel();
                    assert_eq!(
                        first.await.unwrap().unwrap_err().code(),
                        ErrorCode::Cancelled
                    );
                }
                subscription.wait_for_drop(false).await;
            }
        }

        #[tokio::test]
        async fn async_only_locality_without_a_root_table_asks_on_every_access() {
            let (_dir, wrapper, inner, _) = setup_with_root(
                EtagStrength::Strong,
                RootInfo {
                    reads_in_place: true,
                    ..test_root()
                },
            );
            inner.force_async_root_info.store(true, Ordering::SeqCst);
            let object = request("test:///same/bytes");
            for expected_queries in 1..=3 {
                read_body(&wrapper, object.clone()).await;
                assert_eq!(inner.root_queries.load(Ordering::SeqCst), expected_queries);
            }
            assert_eq!(inner.stats.load(Ordering::SeqCst), 0);
            assert_eq!(inner.root_listings.load(Ordering::SeqCst), 1);
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 3);
            // The same URL changes from in-place to remote. A memoized
            // per-address answer would suppress both the fill and the hit.
            *inner.root_info.lock().unwrap() = Ok(test_root());
            assert_cached_remote(&wrapper, &inner, object.input.address.as_str()).await;
            // Two locality queries plus the first remote stat's strength discovery.
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 6);
        }

        #[tokio::test]
        async fn route_evidence_identification_retries_after_cancellation_only() {
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            *inner.next_root_error.lock().unwrap() = Some(ErrorCode::Cancelled);
            let first = request("test:///first");
            let found = wrapper
                .identify_route_evidence(
                    &first.input.address,
                    &first.extensions,
                    RouteValidator::Strong,
                    None,
                )
                .await
                .unwrap();
            assert!(found.is_none());
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
            assert_eq!(wrapper.route_validators.lookup(&first.input.address), None);

            // Because cancellation did not mark the origin unlearnable, the next query succeeds.
            wrapper.read(first.clone(), None).await.unwrap();
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 2);
            assert_eq!(
                wrapper.route_validators.lookup(&first.input.address),
                Some(RouteValidator::Strong)
            );

            // A non-cancellation failure marks the origin unlearnable so siblings stop querying.
            let (_dir, wrapper, inner, _) = setup_with_root(EtagStrength::Strong, test_root());
            *inner.next_root_error.lock().unwrap() = Some(ErrorCode::Unsupported);
            wrapper
                .read(request("s3://unlearnable/a"), None)
                .await
                .unwrap();
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
            wrapper
                .read(request("s3://unlearnable/b"), None)
                .await
                .unwrap();
            assert_eq!(inner.root_queries.load(Ordering::SeqCst), 1);
        }
    }

    fn wrapper_with_stat(cache: Arc<AvailabilityCache>, info: ObjectInfo) -> ByteCacheWrapper {
        wrapper_with_inner(cache, Arc::new(StatInfoLayer { info }))
    }

    async fn seed_fallback(cache: &Arc<AvailabilityCache>, address: &Url, etag: &str) -> String {
        let content_key = content_cache_key("p", address, etag);
        cache
            .put(&content_key, b"old bytes")
            .expect("seed cached content");
        let snapshot = snapshot_avail(cache, "p", address).await;
        assert_eq!(
            record_latest_impl(cache, "p", address, snapshot, etag).await,
            PublishOutcome::Settled
        );
        content_key
    }

    async fn publish_observed_fill_async(
        cache: &Arc<AvailabilityCache>,
        partition: &str,
        address: &Url,
        observed: &[u8],
        etag: &str,
    ) -> Result<bool> {
        let cache = Arc::clone(cache);
        let partition = partition.to_owned();
        let address = address.clone();
        let observed = observed.to_vec();
        let etag = etag.to_owned();
        blocking::run(move |pool| {
            publish_observed_fill(pool, &cache, &partition, &address, &observed, &etag)
        })
        .await
        .map_err(blocking::join_error)?
    }

    fn legacy_content_cache_key(partition: &str, address: &Url, etag: &str) -> String {
        format!("{partition}\0{address}\0{etag}")
    }

    #[test]
    fn exact_removal_retries_only_transient_failures_once() {
        let mut attempts = 0;
        let value = retry_transient_once(|| {
            attempts += 1;
            if attempts == 1 {
                Err(Error::new(ErrorCode::Transient, "database is busy"))
            } else {
                Ok("removed")
            }
        })
        .expect("the transient retry succeeds");
        assert_eq!(value, "removed");
        assert_eq!(attempts, 2);

        attempts = 0;
        let error = retry_transient_once(|| -> Result<()> {
            attempts += 1;
            Err(Error::new(ErrorCode::Internal, "corrupt value"))
        })
        .expect_err("a non-transient failure is returned directly");
        assert_eq!(error.code(), ErrorCode::Internal);
        assert_eq!(attempts, 1);
    }

    /// The bare-UTF-8-etag row of the first availability encoding.
    fn legacy_v1_row(etag: &str) -> Vec<u8> {
        etag.as_bytes().to_vec()
    }

    /// The untagged `epoch (u64 LE) || etag` row of the second encoding.
    fn legacy_v2_row(epoch: u64, etag: &str) -> Vec<u8> {
        let mut row = epoch.to_le_bytes().to_vec();
        row.extend_from_slice(etag.as_bytes());
        row
    }

    #[tokio::test]
    async fn legacy_availability_namespaces_are_unreachable_and_reclaimed() {
        // Both abandoned encodings are ambiguous against each other and against
        // the current one: an untagged small-epoch row leads with NUL bytes,
        // which decode as valid UTF-8, so reading it as a bare etag hands back
        // a corrupt validator, and an untagged tombstone reads as a live one.
        // The current key namespace must not see either, and the sweep must
        // reclaim them rather than leave them to eviction.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///legacy").unwrap();
        let [oldest_prefix, pre_strength_prefix, _] = legacy_availability_prefixes(partition);
        let oldest_key = format!("{oldest_prefix}{address}");

        for row in [
            legacy_v1_row("v1-abcde"),
            legacy_v2_row(0, "abc123"),
            legacy_v2_row(1, ""),
            // The case that corrupts rather than merely confuses: an epoch of
            // 1 puts a `1` in the byte the current encoding reads as its
            // version, and a validator of ordinary hash length carries the row
            // past the header, so this parses as a live validator built from
            // the tail of a real etag.
            legacy_v2_row(1, "0123456789abcdef0123456789abcdef"),
        ] {
            cache.put(&oldest_key, &row).expect("seed a legacy row");
            assert_eq!(
                last_known_validator_impl(&cache, partition, &address).await,
                None,
                "a row under an abandoned namespace must never answer the fallback"
            );
        }

        // Version 1 of the strength-gating payload occupies `\u{2}`. Version 2
        // uses a distinct namespace, so the v1 row is reclaimable by prefix
        // without trusting or scanning its payload.
        let pre_strength_key = format!("{pre_strength_prefix}{address}");
        let mut pre_strength_row = encode_avail("weak-origin-validator");
        pre_strength_row[0] = 1;
        cache
            .put(&pre_strength_key, &pre_strength_row)
            .expect("seed a version-1 availability row");

        sweep_legacy_cache_rows(&cache, partition);
        assert!(
            cache.get_entry_async(&oldest_key).await.unwrap().is_none(),
            "the sweep must reclaim the oldest availability namespace"
        );
        assert!(
            cache
                .get_entry_async(&pre_strength_key)
                .await
                .unwrap()
                .is_none(),
            "the sweep must reclaim version-1 rows from the pre-strength namespace"
        );
    }

    #[tokio::test]
    async fn the_strong_only_namespaces_are_isolated_and_reclaimed() {
        let (cache, _dir) = open_cache();
        let address = Url::parse("mem:///legacy").unwrap();
        // This was an opaque strong etag, not a typed weak validator.
        let etag = "\0Wopaque";
        let content = format!("p\u{3}{address}\0{etag}");
        let orphan = "p\u{3}mem:///orphan\0v1";
        let availability = format!("p\u{4}{address}");
        cache.put(&content, b"old body").unwrap();
        cache.put(orphan, b"orphan body").unwrap();
        cache.put(&availability, &encode_avail(etag)).unwrap();
        assert!(
            cache
                .lookup(&content_cache_key("p", &address, etag))
                .unwrap()
                .is_none()
        );
        assert!(
            last_known_validator_impl(&cache, "p", &address)
                .await
                .is_none()
        );
        sweep_legacy_cache_rows(&cache, "p");
        for key in [&content, orphan, &availability] {
            assert!(
                cache.get_entry_async(key).await.unwrap().is_none(),
                "{key:?}"
            );
        }
    }

    #[tokio::test]
    async fn the_legacy_sweep_reclaims_pre_strength_content_without_a_pointer() {
        // Availability rows can be evicted independently, so construction must
        // recognize the old content namespace directly. Otherwise an orphaned
        // pre-strength body remains forever in an unbudgeted cache even though
        // no current lookup can reach it.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///legacy").unwrap();

        let content_key = legacy_content_cache_key(partition, &address, "v1");
        cache
            .put(&content_key, b"legacy body")
            .expect("seed a body");

        sweep_legacy_cache_rows(&cache, partition);

        assert!(
            cache.get_entry_async(&content_key).await.unwrap().is_none(),
            "the sweep must reclaim pre-strength content without an availability pointer"
        );
    }

    #[tokio::test]
    async fn the_legacy_sweep_leaves_a_cache_that_has_no_legacy_rows_alone() {
        // The namespace identifies legacy content directly. A cache holding
        // only current rows has nothing to migrate, so construction must not
        // cold-start it.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///current").unwrap();
        let content_key = content_cache_key(partition, &address, "v1");
        let availability_key = availability_index_key(partition, &address);
        cache
            .put(&content_key, b"current body")
            .expect("seed a body");
        cache
            .put(&availability_key, &encode_avail("v1"))
            .expect("seed a current availability row");

        sweep_legacy_cache_rows(&cache, partition);

        assert!(
            cache.get_entry_async(&content_key).await.unwrap().is_some(),
            "a cache with no legacy rows must keep its content"
        );
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "the sweep must keep current version-2 availability rows"
        );
    }

    #[tokio::test]
    async fn row_of_an_unknown_version_reports_no_validator() {
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///future").unwrap();
        let mut row = encode_avail("v-future");
        row[0] = AVAIL_VERSION + 1;
        cache
            .put(&availability_index_key(partition, &address), &row)
            .expect("seed a future-version row");

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "a row this build cannot interpret must not answer the fallback"
        );
    }

    #[tokio::test]
    async fn pre_strength_gating_row_reports_no_validator() {
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///pre-strength-gating").unwrap();
        assert_eq!(AVAIL_VERSION, 2);
        let mut row = encode_avail("weak-origin-validator");
        row[0] = 1;
        cache
            .put(&availability_index_key(partition, &address), &row)
            .expect("seed a pre-strength-gating row");

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "a row minted before strength gating must not answer the fallback"
        );
    }

    #[tokio::test]
    async fn pre_strength_gating_content_is_unreachable_to_a_strong_lookup() {
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///pre-strength-content").unwrap();
        let etag = "shared-wire-token";
        let legacy_key = legacy_content_cache_key(partition, &address, etag);
        cache
            .put(&legacy_key, b"historical weak bytes")
            .expect("seed pre-strength content");

        let info = cached_object_info(address.clone(), 19, Some(etag.to_string()));
        let wrapper = wrapper_with_stat(Arc::clone(&cache), info);
        let mut request = Request::new(ReadRequest {
            address: address.clone(),
            options: ReadOptions::default(),
        });
        request
            .extensions
            .insert(READ_TO_BYTES_EXTENSION, Vec::new());

        let error = match wrapper.read(request, None).await {
            Ok(_) => panic!("the strict lookup served pre-strength content"),
            Err(error) => error,
        };
        assert_eq!(
            error.code(),
            ErrorCode::Unsupported,
            "a cache miss must reach the test layer's unsupported read"
        );
        assert!(
            cache
                .get_entry_async(&legacy_key)
                .await
                .expect("look up legacy content")
                .is_some(),
            "the test must prove key unreachability, not accidental removal"
        );
        assert!(
            cache
                .get_entry_async(&content_cache_key(partition, &address, etag))
                .await
                .expect("look up current content")
                .is_none(),
            "no current-namespace content was seeded"
        );
    }

    #[tokio::test]
    async fn successful_untrusted_stat_invalidates_a_strong_fallback() {
        for (name, etag, strength) in [
            ("unspecified", "v2", EtagStrength::Unspecified),
            ("empty", "", EtagStrength::Strong),
        ] {
            let (cache, _dir) = open_cache();
            let address = Url::parse(&format!("mem:///{name}")).unwrap();
            let old_content = seed_fallback(&cache, &address, "v1").await;
            let mut info = cached_object_info(address.clone(), 9, Some(etag.to_string()));
            info.etag_strength = strength;
            info.mtime = Some(std::time::UNIX_EPOCH);
            let wrapper = wrapper_with_stat(Arc::clone(&cache), info);

            let probe = wrapper
                .lookup_etag(&Extensions::new(), &address, None)
                .await
                .expect("stat succeeds");

            assert_eq!(probe.validator, None, "{name} etag must bypass lookup");
            assert_eq!(
                last_known_validator_impl(&cache, "p", &address).await,
                None,
                "{name} etag must invalidate the older fallback"
            );
            assert!(
                cache
                    .get_entry_async(&old_content)
                    .await
                    .expect("lookup old content")
                    .is_none(),
                "{name} etag must reclaim the content the fallback named"
            );

            let key = availability_index_key("p", &address);
            let settled = cache
                .get_entry_async(&key)
                .await
                .expect("read settled availability row")
                .expect("clearing a live fallback leaves a tombstone")
                .bytes;
            let second = wrapper
                .lookup_etag(&Extensions::new(), &address, None)
                .await
                .expect("the repeated stat succeeds");
            assert_eq!(second.validator, None);
            assert_eq!(
                cache
                    .get_entry_async(&key)
                    .await
                    .expect("read repeated availability row")
                    .expect("the existing tombstone remains")
                    .bytes,
                settled,
                "{name} etag must not rotate an already-settled tombstone"
            );
        }
    }

    #[tokio::test]
    async fn repeated_untrusted_reads_leave_a_cold_address_out_of_the_index() {
        for (name, strength) in [("unspecified", EtagStrength::Unspecified)] {
            let (cache, _dir) = open_cache();
            let address = Url::parse(&format!("mem:///{name}-cold")).unwrap();
            let mut info = cached_object_info(address.clone(), 4, Some("opaque".to_string()));
            info.etag_strength = strength;
            let wrapper = wrapper_with_inner(
                Arc::clone(&cache),
                Arc::new(StaticReadLayer {
                    info,
                    bytes: b"body".to_vec(),
                }),
            );
            let key = availability_index_key("p", &address);
            let availability_swaps = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let seam_swaps = Arc::clone(&availability_swaps);
            let seam_key = key.clone();
            cache.set_compare_and_put_seam(Arc::new(move |target, _phase| {
                if target == seam_key {
                    seam_swaps.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }));

            for _ in 0..2 {
                let result = wrapper
                    .read(
                        Request::new(ReadRequest {
                            address: address.clone(),
                            options: ReadOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .expect("the untrusted backend read succeeds");
                let ReadResult::Bytes { bytes, .. } = result else {
                    panic!("the static backend returns bytes");
                };
                assert_eq!(bytes, b"body");
                assert!(
                    cache.get_entry_async(&key).await.unwrap().is_none(),
                    "{name} reads must not seed or rewrite an availability tombstone"
                );
            }
            assert_eq!(
                availability_swaps.load(std::sync::atomic::Ordering::SeqCst),
                0,
                "{name} reads must not stage any availability CAS write"
            );
        }
    }

    #[tokio::test]
    async fn superseded_fallback_clear_preserves_a_publication_after_its_observation() {
        // An age-rejected read observes row V1 while its own result names V2.
        // A concurrent eligible fill then publishes V2. The clear must act on
        // the V1 bytes it observed, not reread the row and tombstone V2.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///age-rejected-race").unwrap();
        seed_fallback(&cache, &address, "v1").await;
        let observed_row = read_avail(&cache, partition, &address).await.unwrap();
        assert_eq!(observed_row.1.as_deref(), Some("v1"));

        let v2_content = content_cache_key(partition, &address, "v2");
        cache
            .put(&v2_content, b"v2 bytes")
            .expect("concurrent fill");
        let concurrent = snapshot_avail(&cache, partition, &address).await;
        assert_eq!(
            record_latest_impl(&cache, partition, &address, concurrent, "v2").await,
            PublishOutcome::Settled
        );

        for observed in ["v2", "v3"] {
            assert!(
                !clear_if_superseded(
                    &cache,
                    partition,
                    &generations(),
                    &address,
                    observed_row.0.as_deref(),
                    observed,
                    false,
                )
                .await
                .expect("compare-and-clear completes"),
                "observed={observed}: the row moved, so the exact-bytes swap must refuse"
            );
            assert_eq!(
                last_known_validator_impl(&cache, partition, &address).await,
                Some("v2".to_string()),
                "observed={observed}: the concurrent publication must survive"
            );
            assert!(
                cache.get_entry_async(&v2_content).await.unwrap().is_some(),
                "observed={observed}: the concurrent publication's content must survive"
            );
        }

        // Without a race, the observed superseded row is cleared, and a row
        // that already names the observed validator is kept.
        assert!(
            !clear_if_superseded(
                &cache,
                partition,
                &generations(),
                &address,
                snapshot_avail(&cache, partition, &address).await.as_deref(),
                "v2",
                false,
            )
            .await
            .unwrap()
        );
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v2".to_string())
        );
        assert!(
            clear_if_superseded(
                &cache,
                partition,
                &generations(),
                &address,
                snapshot_avail(&cache, partition, &address).await.as_deref(),
                "v3",
                false,
            )
            .await
            .unwrap()
        );
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None
        );
        assert!(cache.get_entry_async(&v2_content).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn untrusted_settlement_preserves_a_later_strong_publication() {
        let (cache, dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///racing-strength").unwrap();
        let key = availability_index_key(partition, &address);
        seed_fallback(&cache, &address, "old").await;

        cache
            .put(&content_cache_key(partition, &address, "new"), b"new bytes")
            .expect("seed the later fill's content");
        let later_row = encode_avail("new");
        let later_entry = cache
            .put("seam://availability/later", &later_row)
            .expect("stage the later availability row");
        let side = Arc::new(Mutex::new(
            rusqlite::Connection::open(
                ovstorage_cache::CacheConfig::new(dir.path().join("cache"))
                    .state_dir()
                    .join("index.sqlite"),
            )
            .expect("side connection opens"),
        ));
        let seam_side = Arc::clone(&side);
        let seam_key = key.clone();
        cache.set_compare_and_put_seam(Arc::new(move |target, phase| {
            if target == seam_key && phase == CompareAndPutPhase::Observed {
                seam_side
                    .lock()
                    .expect("side connection lock")
                    .execute(
                        "UPDATE entries SET cas_key = ?2, size = ?3 WHERE resolved_target = ?1",
                        rusqlite::params![target, later_entry.cas_key, later_row.len() as u64],
                    )
                    .expect("the later strong fill publishes");
            }
        }));

        clear_live_fallback_impl(&cache, partition, &generations(), &address)
            .await
            .expect("untrusted settlement completes");

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("new".to_string()),
            "the exact-row comparison must preserve a strong fill published after the observation"
        );
        assert!(
            cache
                .get_entry_async(&content_cache_key(partition, &address, "new"))
                .await
                .unwrap()
                .is_some(),
            "preserving the later publication must preserve the body it names"
        );
    }

    #[tokio::test]
    async fn untrusted_read_completion_preserves_a_post_stat_strong_publication() {
        let (cache, _dir) = open_cache();
        let address = Url::parse("mem:///between-settlements").unwrap();
        seed_fallback(&cache, &address, "old").await;
        let mut info = cached_object_info(address.clone(), 15, Some("weak".to_string()));
        info.etag_strength = EtagStrength::Unspecified;
        let wrapper = wrapper_with_inner(
            Arc::clone(&cache),
            Arc::new(PublishBetweenSettlementsLayer {
                info,
                cache: Arc::clone(&cache),
            }),
        );

        let result = wrapper
            .read(
                Request::new(ReadRequest {
                    address: address.clone(),
                    options: ReadOptions::default(),
                }),
                None,
            )
            .await
            .expect("the untrusted read succeeds");
        let ReadResult::Bytes { bytes, .. } = result else {
            panic!("the fixture returns bytes");
        };
        assert_eq!(bytes, b"untrusted bytes");
        assert_eq!(
            last_known_validator_impl(&cache, "p", &address).await,
            Some("later-strong".to_string()),
            "completion must not clear a strong row published after stat settlement"
        );
    }

    #[tokio::test]
    async fn successful_stat_without_an_etag_preserves_a_strong_fallback() {
        let (cache, _dir) = open_cache();
        let address = Url::parse("mem:///statless").unwrap();
        let old_content = seed_fallback(&cache, &address, "v1").await;
        let info = cached_object_info(address.clone(), 9, None);
        let wrapper = wrapper_with_stat(Arc::clone(&cache), info);

        let probe = wrapper
            .lookup_etag(&Extensions::new(), &address, None)
            .await
            .expect("stat succeeds");

        assert_eq!(probe.validator, None);
        assert_eq!(
            last_known_validator_impl(&cache, "p", &address).await,
            Some("v1".to_string()),
            "an absent stat etag carries no evidence against the fallback"
        );
        assert!(
            cache
                .get_entry_async(&old_content)
                .await
                .expect("lookup old content")
                .is_some(),
            "the preserved fallback must keep the content it names"
        );
    }

    #[tokio::test]
    async fn write_through_publish_fences_a_concurrent_pre_write_read() {
        // A read snapshots the row, a write-through of a newer version lands,
        // and only then does the read's fill try to publish. The write's
        // validator must survive, and so must its content row.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let v1_content = content_cache_key(partition, &address, "v1");
        let v2_content = content_cache_key(partition, &address, "v2");

        // Steady state: v1 is the published validator.
        cache
            .put(&v1_content, b"v1-bytes")
            .expect("seed v1 content");
        let seed = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, seed, "v1").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string())
        );

        // A read starts and snapshots the row.
        let read_snapshot = snapshot_avail(&cache, partition, &address).await;

        // A write-through of v2 lands while that read is in flight.
        cache
            .put(&v2_content, b"v2-bytes")
            .expect("write v2 content");
        let write_snapshot = snapshot_avail(&cache, partition, &address).await;
        publish_mutation_impl(&cache, partition, &address, write_snapshot, "v2")
            .await
            .expect("publish v2");

        // The slow read finally publishes. The row moved, so it must not.
        cache
            .put(&v1_content, b"v1-bytes")
            .expect("read re-fills v1");
        let _ = record_latest_impl(&cache, partition, &address, read_snapshot, "v1").await;

        // The safety property: whatever the row ends up naming, it must not be
        // the validator the write superseded.
        //
        // It ends up naming nothing. A refused publish removes the row, because
        // a reader cannot tell whether the state that beat it is newer or older
        // than its own -- so it cannot leave a validator it knows differs from
        // the one it proved. Here the row held v2, which was correct, and the
        // refusal discards it: the cost of that rule is a lost fallback entry
        // when a read loses a race to a write. The next read re-seeds it.
        assert_ne!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "the pre-write read must not republish the validator the write superseded"
        );
        assert!(
            cache
                .get_entry_async(&v2_content)
                .await
                .expect("lookup")
                .is_some(),
            "the fenced publish must not prune the write's content row"
        );
    }

    #[tokio::test]
    async fn clear_fences_a_concurrent_read_under_size_pressure() {
        // A read snapshots the row, a clear tombstones it, and cache pressure
        // then evicts everything it can before the read publishes. Losing the
        // tombstone must not restore the fill's licence to publish: an absent
        // row matches no snapshot.
        let (cache, _dir) = open_capped_cache(Some(64));
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();

        let read_snapshot = snapshot_avail(&cache, partition, &address).await;
        assert!(
            read_snapshot.is_some(),
            "an absent row is seeded, not skipped"
        );

        clear_latest_impl(&cache, partition, &generations(), &address)
            .await
            .expect("clear");

        // Blow past the budget. Availability rows are ordinary evictable rows,
        // and the tombstone is both the oldest and the smallest.
        for index in 0..8 {
            cache
                .put(
                    &content_cache_key(partition, &address, &format!("filler-{index}")),
                    &[b'x'; 64],
                )
                .expect("filler fill");
        }

        assert!(
            cache
                .get_entry_async(&availability_index_key(partition, &address))
                .await
                .expect("lookup")
                .is_none(),
            "the premise of this test is that size pressure took the tombstone"
        );

        let _ = record_latest_impl(&cache, partition, &address, read_snapshot, "v1").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "the cleared validator must not be republished after size pressure"
        );
    }

    #[tokio::test]
    async fn subtree_removal_and_reupload_cycle_cannot_restore_a_snapshot() {
        // The ABA construction: a subtree delete removes the row, the object is
        // re-uploaded, and it is deleted again. A per-address counter restarts
        // at zero on the removal and can land back on the value the slow read
        // captured; the row's nonce cannot be re-derived, so the snapshot never
        // matches again.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let parent = Url::parse("mem:///dir/").unwrap();
        let address = Url::parse("mem:///dir/obj").unwrap();

        let seed = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, seed, "v2").await;

        // A slow read snapshots the published row.
        let read_snapshot = snapshot_avail(&cache, partition, &address).await;

        // delete `dir/` -> re-upload -> delete `dir/` again.
        clear_subtree_impl(&cache, partition, &generations(), &parent).expect("subtree delete");
        let reupload_snapshot = snapshot_avail(&cache, partition, &address).await;
        publish_mutation_impl(&cache, partition, &address, reupload_snapshot, "v3")
            .await
            .expect("re-upload");
        clear_subtree_impl(&cache, partition, &generations(), &parent).expect("subtree delete");

        let _ = record_latest_impl(&cache, partition, &address, read_snapshot.clone(), "v2").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "a twice-deleted object must not regain a validator from a stale read"
        );

        // The assertion above holds for a reason weaker than the one under
        // test: the row is absent, so ANY expected value refuses. Recreate it
        // naming `v2` -- the validator the stale snapshot itself names -- so the
        // encoding and the validator both match and the NONCE is the only
        // difference left between the two rows. A constant nonce would make
        // them byte-identical and let the stale read publish below.
        let key = availability_index_key(partition, &address);
        let reborn = encode_avail("v2");
        assert_ne!(
            Some(&reborn),
            read_snapshot.as_ref(),
            "encoding one validator twice must not reproduce the same row"
        );
        assert!(
            compare_and_put_off_runtime(&cache, &key, None, reborn.clone())
                .await
                .expect("recreate the row"),
            "the row is absent, so the seed applies"
        );
        let _ = record_latest_impl(&cache, partition, &address, read_snapshot, "v2").await;
        // Both rows name `v2`, so "the row names v2" can no longer tell a
        // refusal from a landed publish. What distinguishes them is the bytes:
        // the successor's row must still be exactly what was written above, not
        // the stale read's re-publication of its own snapshot.
        let (current, _) = read_avail(&cache, partition, &address)
            .await
            .expect("the row is readable");
        assert_eq!(
            current.as_ref(),
            Some(&reborn),
            "a snapshot of a retired row must not publish against its successor, \
             even when both name the same validator"
        );
    }

    #[tokio::test]
    #[cfg(unix)]
    async fn an_unreadable_row_neither_spins_nor_fails_the_read() {
        // The `entries` row is present but its blob cannot be read. Collapsing
        // that to "row absent" computes the same expected value on every pass
        // while the swap keeps refusing against the present row, so a retry
        // loop's exit condition is unreachable. And the failure must stay
        // best-effort: erroring here would fail or spare the caller's read
        // purely by whether it started before or after the fault.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let key = availability_index_key(partition, &address);
        let entry = cache.put(&key, &encode_avail("v1")).expect("seed row");

        // Replace the blob with a symlink to itself: the row still resolves,
        // and reading it fails with a loop error rather than NotFound (which
        // would self-heal into a clean miss). Unlinking it still works, so the
        // clear's fallback path is exercised rather than a stand-in failure.
        std::fs::remove_file(&entry.path).expect("unlink blob");
        std::os::unix::fs::symlink(&entry.path, &entry.path).expect("blob path becomes unreadable");

        assert_eq!(
            snapshot_avail(&cache, partition, &address).await,
            None,
            "an unreadable row yields no snapshot to publish against"
        );
        // Terminates, and reports nothing to the caller.
        let _ = record_latest_impl(&cache, partition, &address, None, "v2").await;

        // A clear must not spin either, and must still invalidate: an
        // invalidation that cannot converge drops the row outright.
        clear_latest_impl(&cache, partition, &generations(), &address)
            .await
            .expect("clear falls back to an unconditional removal");
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "the clear invalidated the fallback despite the unreadable row"
        );
    }

    #[tokio::test]
    async fn a_snapshotless_read_skips_the_availability_publish() {
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();

        let _ = record_latest_impl(&cache, partition, &address, None, "v1").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "a fill with no snapshot must not publish an unfenced validator"
        );
    }

    #[tokio::test]
    async fn a_first_fill_publishes_against_its_seeded_row() {
        // The fence must not cost the common case: a cold read seeds a
        // tombstone, and its own fill publishes against exactly that row.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///cold").unwrap();

        let snapshot = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, snapshot, "v1").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "a cold read's own fill must publish"
        );
    }

    /// A cache whose blob publications [`block_publication`] can make fail:
    /// it turns the CAS root into a regular file, so every publication fails
    /// at `create_dir_all`. Models a cache whose disk refuses writes (ENOSPC)
    /// or whose SQLite is contended -- both ordinary conditions for a cache,
    /// and both reaching the same error path. [`unblock_publication`] puts the
    /// CAS root back, so the blobs published before the block are on disk
    /// again for whatever reads the index afterwards.
    ///
    /// Blocking the CAS root rather than the individual shards is what makes
    /// this deterministic: `encode_avail` picks a fresh random nonce, so the
    /// blob's shard is uniformly random and per-shard blocking leaves a
    /// one-in-however-many-shards-already-exist chance that the publication
    /// simply succeeds.
    fn blockable_cache() -> (
        Arc<AvailabilityCache>,
        std::path::PathBuf,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache_root = dir.path().join("cache");
        let cache = Cache::open(CacheConfig {
            cache_root: cache_root.clone(),
        })
        .expect("cache opens");
        (
            AvailabilityCache::from_cache(Arc::new(cache)),
            cache_root,
            dir,
        )
    }

    fn block_publication(cache_root: &std::path::Path) {
        let cas = ovstorage_cache::CacheConfig::new(cache_root)
            .store_dir()
            .join("sha256");
        if cas.exists() {
            std::fs::rename(&cas, cache_root.join("sha256.aside")).expect("set the CAS root aside");
        }
        std::fs::write(&cas, b"").expect("block the CAS root");
    }

    fn unblock_publication(cache_root: &std::path::Path) {
        let cas = ovstorage_cache::CacheConfig::new(cache_root)
            .store_dir()
            .join("sha256");
        std::fs::remove_file(&cas).expect("unblock the CAS root");
        let aside = cache_root.join("sha256.aside");
        if aside.exists() {
            std::fs::rename(&aside, &cas).expect("restore the CAS root");
        }
    }

    #[tokio::test]
    async fn a_racing_delete_survives_a_write_through_publish() {
        // The mainline delete-versus-write race. The write completes at the
        // backend, and the delete lands before the write publishes its
        // validator. Retrying the swap would read the delete's tombstone and
        // overwrite it, resurrecting a deleted object under the fallback.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();

        let seed = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, seed, "v0").await;

        // The write snapshots the row, then its backend write runs.
        let write_snapshot = snapshot_avail(&cache, partition, &address).await;

        // A delete completes during that window.
        clear_latest_impl(&cache, partition, &generations(), &address)
            .await
            .expect("delete");

        // Only now does the write publish.
        publish_mutation_impl(&cache, partition, &address, write_snapshot, "v1")
            .await
            .expect("publish is refused, not failed");

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "a delete that landed during the write must not be overwritten by it"
        );
    }

    #[tokio::test]
    async fn a_write_through_publish_that_cannot_write_removes_the_stale_row() {
        // The backend write has already landed, so the availability row names
        // a validator this write superseded. If the swap cannot be written,
        // leaving that row is the one outcome that later serves the pre-write
        // body under the lost-backing fallback.
        let (writable, cache_root, _dir) = blockable_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let key = availability_index_key(partition, &address);

        let seed = snapshot_avail(&writable, partition, &address).await;
        let _ = record_latest_impl(&writable, partition, &address, seed, "v0").await;
        let write_snapshot = snapshot_avail(&writable, partition, &address).await;
        assert_eq!(
            last_known_validator_impl(&writable, partition, &address).await,
            Some("v0".to_string())
        );

        block_publication(&cache_root);
        publish_mutation_impl(&writable, partition, &address, write_snapshot, "v1")
            .await
            .expect("an unwritable publish falls back to removal");
        unblock_publication(&cache_root);

        // Assert the ROW is gone, not merely that no validator reads back: a
        // tombstone and an absent row both report `None`, so the weaker
        // assertion would pass without the fail-safe firing.
        assert!(
            writable
                .get_entry_async(&key)
                .await
                .expect("lookup")
                .is_none(),
            "the superseded validator's row must not survive a failed publish"
        );
    }

    #[tokio::test]
    async fn a_clear_that_cannot_write_removes_the_stale_row() {
        // Same shape for invalidation: the backend delete has landed, so a
        // tombstone that cannot be written must become a removal rather than
        // leaving the deleted object's validator answering.
        let (writable, cache_root, _dir) = blockable_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let key = availability_index_key(partition, &address);

        let seed = snapshot_avail(&writable, partition, &address).await;
        let _ = record_latest_impl(&writable, partition, &address, seed, "v0").await;

        block_publication(&cache_root);
        clear_latest_impl(&writable, partition, &generations(), &address)
            .await
            .expect("an unwritable clear falls back to removal");
        unblock_publication(&cache_root);

        // A tombstone would also read back as `None`, so assert the row itself
        // is gone -- otherwise this cannot distinguish the fail-safe from an
        // ordinary successful tombstone.
        assert!(
            writable
                .get_entry_async(&key)
                .await
                .expect("lookup")
                .is_none(),
            "a deleted object's row must not survive a failed clear"
        );
    }

    #[tokio::test]
    async fn a_cold_read_publishes_when_the_budget_holds_object_and_bookkeeping() {
        // Whenever the budget has room for the object plus its bookkeeping,
        // the seeded row survives the fill and the publish lands.
        let budget = 4096;
        let (cache, _dir) = open_capped_cache(Some(budget));
        let partition = "p";
        let address = Url::parse("mem:///big").unwrap();
        let content_key = content_cache_key(partition, &address, "v1");

        let snapshot = snapshot_avail(&cache, partition, &address).await;
        // Fill, then publish -- the order the read paths use.
        cache
            .put(&content_key, &vec![b'x'; budget as usize - 128])
            .expect("content fill");
        let _ = record_latest_impl(&cache, partition, &address, snapshot, "v1").await;

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "a cold read of a large object must still publish its validator"
        );
        assert!(
            cache.get_entry_async(&content_key).await.unwrap().is_some(),
            "and must keep the content that validator names"
        );
    }

    #[tokio::test]
    async fn a_budget_too_small_for_object_plus_bookkeeping_keeps_the_object() {
        // Pins the known limitation rather than hiding it. An object sized at
        // the whole budget cannot coexist with any bookkeeping row, so the
        // availability row -- the older and smaller candidate -- is evicted by
        // the fill and the publish then refuses. The address keeps its content
        // and loses its fallback.
        //
        // Ordering does not change this: the published row is the same size as
        // the seed it replaces, so publishing first merely means the fill
        // evicts the published row instead of the seed. The remedy is
        // configuration -- `max_object_bytes` well under `max_bytes`.
        let budget = 512u64;
        let partition = "p";
        let address = Url::parse("mem:///exact").unwrap();
        let content_key = content_cache_key(partition, &address, "v1");
        let body = vec![b'x'; budget as usize];

        let (cache, _dir) = open_capped_cache(Some(budget));
        let snapshot = snapshot_avail(&cache, partition, &address).await;
        cache.put(&content_key, &body).expect("content fill");
        let _ = record_latest_impl(&cache, partition, &address, snapshot, "v1").await;

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "the bookkeeping row is the first eviction candidate at this budget"
        );
        assert!(
            cache.get_entry_async(&content_key).await.unwrap().is_some(),
            "the object itself is retained, and the strict path still serves it"
        );
    }

    #[tokio::test]
    async fn a_read_that_finds_no_validator_leaves_no_row_behind() {
        // Snapshotting an absent row seeds it, so the snapshot has to be gated
        // on the object existing. An existence-check-heavy workload -- an asset
        // resolver walking candidate paths -- would otherwise write one row and
        // one CAS blob per miss until eviction.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///missing").unwrap();
        let key = availability_index_key(partition, &address);

        // What the read path does when `lookup_etag` yields nothing: no
        // snapshot, hence no seed.
        let snapshot: Option<Vec<u8>> = None;
        let _ = record_latest_impl(&cache, partition, &address, snapshot, "v1").await;

        assert!(
            cache.get_entry_async(&key).await.expect("lookup").is_none(),
            "a probe of a nonexistent address must leave no availability row"
        );
    }

    #[tokio::test]
    async fn a_stream_tee_publishes_against_the_read_start_snapshot() {
        // A delete that completes while `inner.read` is still pending is
        // invisible to the tee's generation guard: the tee registers only after
        // `inner.read` returns, so the delete bumps nothing. The read-start
        // snapshot is the only evidence the tee carries that the world moved,
        // so the commit at EOF must publish against it rather than re-reading
        // the row -- a re-read would find the delete's tombstone and treat it
        // as the state to overwrite.
        use futures::StreamExt as _;

        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///streamed").unwrap();

        let seed = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, seed, "v0").await;

        // The read begins and snapshots the row.
        let read_snapshot = snapshot_avail(&cache, partition, &address).await;

        // A delete completes while `inner.read` is still pending. It bumps the
        // generations map, but no tee is registered yet, so nothing is marked.
        let generations = generations();
        clear_latest_impl(&cache, partition, &generations, &address)
            .await
            .expect("delete");

        // Only now does the read return a stream and the tee register.
        let (registration, start_generation) =
            TeeRegistration::register(generations, &address).await;
        assert_eq!(
            registration.current(),
            start_generation,
            "the delete landed before registration, so the guard sees nothing"
        );

        let body = b"old-body".to_vec();
        let put = cache
            .begin_streaming_put(&content_cache_key(partition, &address, "v1"), None)
            .expect("streaming put");
        let source: ReadStream = Box::pin(futures::stream::iter([Ok(bytes::Bytes::from(
            body.clone(),
        ))]));
        let proof = ProvenValidator::proved(&cached_object_info(
            address.clone(),
            body.len() as u64,
            Some("v1".to_string()),
        ))
        .expect("a read result with a validator");
        let guard = ReadGuard::arm(
            &cache,
            partition,
            &address,
            &proof,
            read_snapshot.as_deref(),
        );
        let mut teed = tee_into_cache(
            source,
            put,
            Arc::clone(&cache),
            partition.to_string(),
            address.clone(),
            proof,
            read_snapshot,
            guard,
            Some(body.len() as u64),
            registration,
            start_generation,
            CacheWatchState::new(false).registrar(),
        );
        while teed.next().await.is_some() {}

        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            None,
            "a stream that began before a delete must not republish its validator"
        );
    }

    #[test]
    fn cached_hit_info_preserves_observed_user_metadata() {
        let address = Url::parse("mem:///obj").unwrap();
        let mut observed = cached_object_info(address.clone(), 9, Some("v1".to_string()));
        observed.user_metadata = Some(UserMetadata::from([("author".into(), "ada".into())]));

        let proof = ProvenValidator::proved(&observed).unwrap();
        let entry = ByteCacheEntry {
            resolved_target: String::new(),
            cas_key: String::new(),
            size: 9,
            path: PathBuf::new(),
            validator: Some(proof.stored),
        };
        let hit = hit_info(address, &entry, &proof.key, Some(&observed)).unwrap();

        let metadata = hit.user_metadata.expect("metadata preserved");
        assert_eq!(metadata.get("author").map(String::as_str), Some("ada"));
    }

    #[test]
    fn only_a_strong_nonempty_etag_is_a_provable_validator() {
        // Empty etags cannot distinguish versions, and weak or unspecified
        // etags do not declare byte identity. Reject all three at the type whose
        // whole job is to mean "a validator I can rely on".
        let address = Url::parse("mem:///obj").unwrap();
        let empty = cached_object_info(address.clone(), 1, Some(String::new()));
        assert_eq!(empty.etag_strength, EtagStrength::Unspecified);
        assert!(
            ProvenValidator::proved(&empty).is_none(),
            "an empty etag is not a usable validator"
        );
        let absent = cached_object_info(address.clone(), 1, None);
        assert_eq!(absent.etag_strength, EtagStrength::Unspecified);
        assert!(
            ProvenValidator::proved(&absent).is_none(),
            "an absent etag is not a validator"
        );
        let mut weak = cached_object_info(address.clone(), 1, Some("weak-v1".to_string()));
        weak.etag_strength = EtagStrength::Weak;
        assert!(
            ProvenValidator::proved(&weak).is_none(),
            "a weak etag is not a trusted content identity"
        );
        let mut unspecified =
            cached_object_info(address.clone(), 1, Some("unknown-v1".to_string()));
        unspecified.etag_strength = EtagStrength::Unspecified;
        assert!(
            ProvenValidator::proved(&unspecified).is_none(),
            "an unspecified etag is not a trusted content identity"
        );
        assert!(
            ProvenValidator::proved(&cached_object_info(address, 1, Some("v1".to_string())))
                .is_some(),
            "a strong validator is usable"
        );
    }

    #[test]
    fn trace_address_redacts_the_entire_query() {
        let address =
            Url::parse("https://h.example/k?X-Amz-Signature=deadbeef&hdnts=exp~hmac=cafe").unwrap();
        assert_eq!(trace_address(&address), "https://h.example/k?<redacted>");
    }

    #[tokio::test]
    async fn cacheable_reads_log_the_result_validator_rejection_once() {
        struct StrongStatRead {
            info: ObjectInfo,
        }

        #[async_trait::async_trait]
        impl Layer for StrongStatRead {
            fn name(&self) -> &str {
                "strong-stat-read"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor(self.name(), LayerType::Backend, false)
            }

            async fn stat(
                &self,
                _request: Request<StatRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ObjectInfo> {
                Ok(cached_object_info(
                    self.info.address.clone(),
                    4,
                    Some("stat-identity".into()),
                ))
            }

            async fn read(
                &self,
                _request: Request<ReadRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ReadResult> {
                Ok(ReadResult::Bytes {
                    bytes: b"body".to_vec(),
                    info: self.info.clone(),
                })
            }
        }

        let logs = ovstorage_test_log::ThreadLogs::start();
        let address =
            Url::parse("https://user:secret@example.com/object?token=private&hdnts=exp~hmac=cafe")
                .unwrap();
        let redacted = trace_address(&address);
        for (etag, strength, reason) in [
            (None, EtagStrength::Strong, Some("no_etag")),
            (Some(""), EtagStrength::Strong, Some("empty_etag")),
            (Some("v1"), EtagStrength::Weak, None),
            (
                Some("v1"),
                EtagStrength::Unspecified,
                Some("unspecified_etag"),
            ),
            (Some("v1"), EtagStrength::Strong, None),
        ] {
            for options in [
                ReadOptions::default(),
                ReadOptions {
                    if_match: Some("pin".into()),
                    ..ReadOptions::default()
                },
                ReadOptions {
                    range: Some(ByteRange {
                        start: 0,
                        end_inclusive: Some(1),
                    }),
                    ..ReadOptions::default()
                },
            ] {
                let cacheable = options.if_match.is_none() && options.range.is_none();
                let (cache, _dir) = open_cache();
                let mut info = cached_object_info(address.clone(), 4, etag.map(str::to_owned));
                info.etag_strength = strength;
                let wrapper = wrapper_with_inner(cache, Arc::new(StrongStatRead { info }));
                logs.clear();
                let result = wrapper
                    .read(
                        Request::new(ReadRequest {
                            address: address.clone(),
                            options,
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                assert!(matches!(result, ReadResult::Bytes { bytes, .. } if bytes == b"body"));
                let events: Vec<_> = logs
                    .events_at(tracing::Level::DEBUG)
                    .into_iter()
                    .filter(|event| {
                        event.field_text("message")
                            == Some("byte cache skipped the fill: the read reported no usable validator")
                    })
                    .collect();
                if let Some(reason) = reason.filter(|_| cacheable) {
                    assert_eq!(events.len(), 1);
                    let logged_address = events[0].field_text("address").unwrap();
                    assert_eq!(logged_address, redacted.as_str());
                    for sensitive in ["user", "secret", "private", "token", "hdnts", "cafe"] {
                        assert!(!logged_address.contains(sensitive));
                    }
                    assert_eq!(events[0].field_text("reason"), Some(reason));
                } else {
                    assert!(events.is_empty());
                }
            }
        }
    }

    #[test]
    fn fill_skip_reasons_follow_the_fill_predicate() {
        assert_eq!(FillSkip::of(None), Some(FillSkip::Redirect));
        let address = Url::parse("https://h.example/k").unwrap();
        for etag in [None, Some(""), Some("v1")] {
            for strength in [
                EtagStrength::Strong,
                EtagStrength::Weak,
                EtagStrength::Unspecified,
            ] {
                for mtime in [None, Some(std::time::UNIX_EPOCH)] {
                    let mut info = cached_object_info(address.clone(), 4, etag.map(str::to_owned));
                    info.etag_strength = strength;
                    info.mtime = mtime;
                    let reason = FillSkip::of(Some(&info));
                    assert_eq!(
                        reason.is_none(),
                        ProvenValidator::whole(&info).is_some(),
                        "{etag:?} {strength:?} {mtime:?}"
                    );
                    // A nonempty Strong or Weak etag is stored, so neither is ever a reason.
                    if etag == Some("v1") && strength != EtagStrength::Unspecified {
                        assert_eq!(reason, None);
                    }
                }
            }
        }
        // The reason names what is missing, not the strength alone.
        let mut info = cached_object_info(address, 4, Some("v1".into()));
        info.etag_strength = EtagStrength::Unspecified;
        assert_eq!(FillSkip::of(Some(&info)), Some(FillSkip::UnspecifiedEtag));
        info.mtime = Some(std::time::UNIX_EPOCH);
        assert_eq!(FillSkip::of(Some(&info)), Some(FillSkip::UnspecifiedEtag));
        info.etag = None;
        assert_eq!(FillSkip::of(Some(&info)), None);
        info.mtime = None;
        assert_eq!(FillSkip::of(Some(&info)), Some(FillSkip::NoEtag));
        info.etag = Some(String::new());
        assert_eq!(FillSkip::of(Some(&info)), Some(FillSkip::EmptyEtag));
    }

    #[tokio::test]
    async fn fill_skips_warn_once_per_reason_and_origin() {
        #[derive(Clone, Copy)]
        enum Shape {
            Bytes,
            InPlace,
            Guarded,
        }

        struct SkippingInner {
            answer: Mutex<(Option<&'static str>, EtagStrength, Shape)>,
        }

        impl SkippingInner {
            fn info(&self, address: &Url) -> (ObjectInfo, Shape) {
                let (etag, strength, shape) = *self.answer.lock().unwrap();
                let mut info = cached_object_info(address.clone(), 4, etag.map(str::to_owned));
                info.etag_strength = strength;
                (info, shape)
            }

            fn delegate(info: ObjectInfo, shape: Shape) -> LocalDelegate {
                LocalDelegate {
                    path: PathBuf::from("/nonexistent/fill-skip"),
                    info,
                    guard: match shape {
                        Shape::InPlace => None,
                        Shape::Bytes | Shape::Guarded => Some(Arc::new(()) as Arc<dyn Send + Sync>),
                    },
                }
            }
        }

        #[async_trait::async_trait]
        impl Layer for SkippingInner {
            fn name(&self) -> &str {
                "skipping-inner"
            }

            fn descriptor(&self) -> LayerKindDescriptor {
                descriptor(self.name(), LayerType::Backend, false)
            }

            async fn read(
                &self,
                request: Request<ReadRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<ReadResult> {
                let (info, shape) = self.info(&request.input.address);
                Ok(match shape {
                    Shape::Bytes => ReadResult::Bytes {
                        bytes: b"body".to_vec(),
                        info,
                    },
                    shape => ReadResult::LocalDelegate(Self::delegate(info, shape)),
                })
            }

            async fn materialize(
                &self,
                request: Request<ReadRequest>,
                _cancel: Option<CancellationToken>,
            ) -> Result<LocalDelegate> {
                let (info, shape) = self.info(&request.input.address);
                Ok(Self::delegate(info, shape))
            }
        }

        let logs = ovstorage_test_log::ThreadLogs::start();
        let (cache, _dir) = open_cache();
        let inner = Arc::new(SkippingInner {
            answer: Mutex::new((None, EtagStrength::Strong, Shape::Bytes)),
        });
        let wrapper = wrapper_with_inner(cache, inner.clone());
        let warnings = || -> Vec<(String, String)> {
            logs.events_at(tracing::Level::WARN)
                .into_iter()
                .filter(|event| {
                    event.field_text("message")
                        == Some("byte cache cannot store reads from this route; see `byte_cache` conditional reads in the configuration docs")
                })
                .map(|event| {
                    (
                        event.field_text("reason").unwrap().to_owned(),
                        event.field_text("origin").unwrap().to_owned(),
                    )
                })
                .collect()
        };
        let (s, w, u) = (
            EtagStrength::Strong,
            EtagStrength::Weak,
            EtagStrength::Unspecified,
        );
        let (bytes, local, guarded) = (Shape::Bytes, Shape::InPlace, Shape::Guarded);
        let (read, mat, v) = (false, true, Some("v1"));
        let secret = "https://user:secret@c.example:8443/private-dir/k?token=hidden";
        // (etag, strength, shape, materialize, address, reason of a new WARN or "")
        let steps = [
            (v, u, bytes, read, "https://a/1", "unspecified_etag"),
            (v, u, bytes, read, "https://a/1", ""),
            (v, u, bytes, read, "https://a/2", ""),
            (v, u, guarded, mat, "https://a/3", ""),
            (v, u, bytes, read, "https://b/1", "unspecified_etag"),
            // A nonempty weak etag is a stored validator, so it is never a reason.
            (v, w, bytes, read, "https://a/1", ""),
            (v, w, guarded, mat, "https://a/6", ""),
            (None, s, guarded, mat, "https://a/4", "no_etag"),
            (Some(""), s, bytes, read, "https://a/5", "empty_etag"),
            // Served in place (an unguarded local delegate): not stored by design.
            (None, s, local, read, "https://d/1", ""),
            (None, s, local, mat, "https://d/2", ""),
            // Positive control: the same result on a guarded delegate warns.
            (None, s, guarded, read, "https://d/1", "no_etag"),
            // A cacheable result warns for nothing.
            (v, s, bytes, read, "https://e/1", ""),
            (v, s, guarded, mat, "https://e/2", ""),
            (None, s, bytes, read, secret, "no_etag"),
        ];
        let mut expected = Vec::new();
        for (etag, strength, shape, materialize, address, warn) in steps {
            *inner.answer.lock().unwrap() = (etag, strength, shape);
            let address = Url::parse(address).unwrap();
            let request = Request::new(ReadRequest {
                address: address.clone(),
                options: ReadOptions::default(),
            });
            if materialize {
                wrapper.materialize(request, None).await.unwrap();
            } else {
                wrapper.read(request, None).await.unwrap();
            }
            let origin = format!(
                "https://{}",
                address.authority().rsplit('@').next().unwrap()
            );
            if !warn.is_empty() {
                expected.push((warn.to_owned(), origin));
            }
            assert_eq!(warnings(), expected, "after {address} {strength:?}");
        }
        // The origin carries no userinfo, path or query.
        assert_eq!(expected.last().unwrap().1, "https://c.example:8443");
    }

    #[tokio::test]
    async fn a_refused_read_publish_does_not_leave_a_validator_it_knows_is_stale() {
        // Two reads race an out-of-band change. R1 is slow: it snapshots the
        // row, reads v1, and publishes late. R2 snapshots the same row, reads
        // v2, and loses the swap to R1. R1 publishing v1 is unavoidable -- the
        // layer cannot see an out-of-band mutation -- but R2 knows v2 is
        // current AND knows the row now holds something else, and must not
        // throw that away: a refusal is not proof that a NEWER state won.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();

        let seed = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, seed, "v0").await;

        // Both reads begin against the same row.
        let r1 = snapshot_avail(&cache, partition, &address).await;
        let r2 = snapshot_avail(&cache, partition, &address).await;
        assert_eq!(r1, r2, "both reads begin against the same row");

        // R1 (slow, holding the older validator) publishes first and wins.
        let _ = record_latest_impl(&cache, partition, &address, r1, "v1").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "R1 took the row"
        );

        // R2, which read v2, is refused.
        let _ = record_latest_impl(&cache, partition, &address, r2, "v2").await;

        assert_ne!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v1".to_string()),
            "a reader that knows v2 is current must not leave v1 answering the fallback"
        );
    }

    #[tokio::test]
    async fn a_read_fill_inside_a_write_window_cannot_leave_the_pre_write_validator() {
        // The refusal path. A read-path fill is NOT necessarily newer than the
        // write it beats to the row: it republishes the validator IT read at
        // its own start, which here is the one the write is superseding. Both
        // publish exactly once by design, so the write cannot retry -- if a
        // refusal left the row alone, the row would name the pre-write
        // validator with its bytes cached, and a later stat outage would serve
        // the pre-write body as current.
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///obj").unwrap();
        let v0_content = content_cache_key(partition, &address, "v0");

        // Steady state: the row names v0. Its content row has been evicted,
        // which is the ordinary state for a capped cache -- availability rows
        // are tens of bytes and survive, content rows do not.
        let seed = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, seed, "v0").await;

        // Read R and write W both snapshot the same unchanged row.
        let read_snapshot = snapshot_avail(&cache, partition, &address).await;
        let write_snapshot = snapshot_avail(&cache, partition, &address).await;
        assert_eq!(
            read_snapshot, write_snapshot,
            "both operations begin against the same row"
        );

        // R's read returns v0 (still current at its stat), re-fills v0's
        // content, and publishes -- winning the row while W is still uploading.
        cache
            .put(&v0_content, b"v0-bytes")
            .expect("read re-fills v0");
        let _ = record_latest_impl(&cache, partition, &address, read_snapshot, "v0").await;
        assert_eq!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v0".to_string()),
            "the read's fill took the row"
        );

        // Only now does W complete at the backend with v1 and try to publish.
        publish_mutation_impl(&cache, partition, &address, write_snapshot, "v1")
            .await
            .expect("a refused publish is not an error");

        assert_ne!(
            last_known_validator_impl(&cache, partition, &address).await,
            Some("v0".to_string()),
            "the row must not still name the validator the write superseded"
        );
    }

    #[tokio::test]
    async fn a_failed_watched_object_clear_still_fences_in_flight_reads() {
        // The single-object twin of the subtree case. A watch event invalidates
        // one address, and the fence must be raised before the removal is
        // attempted -- the removal is a SQLite statement that can block or
        // fail, and until the fence is up a draining read tee can commit
        // against an unchanged generation and an unchanged row.
        //
        // A trigger that aborts every row deletion makes the removal fail
        // outright, which pins the invariant: whatever the removal does, the
        // fence is already up.
        let (cache, dir) = open_cache();
        let address = Url::parse("mem:///watched").unwrap();
        cache
            .put(&availability_index_key("p", &address), &encode_avail("v1"))
            .expect("seed the availability row");
        rusqlite::Connection::open(
            ovstorage_cache::CacheConfig::new(dir.path().join("cache"))
                .state_dir()
                .join("index.sqlite"),
        )
        .expect("side connection")
        .execute_batch(
            "CREATE TRIGGER refuse_removal BEFORE DELETE ON entries \
             BEGIN SELECT RAISE(ABORT, 'removal refused by the test'); END;",
        )
        .expect("install the trigger");

        let generations = generations();
        let (registration, start) = TeeRegistration::register(generations.clone(), &address).await;

        let cleared = clear_watched_object(&cache, "p", &generations, &address);

        assert!(
            cleared.is_err(),
            "the premise of this test is that the removal could not run"
        );
        assert_ne!(
            registration.current(),
            start,
            "an in-flight read must be fenced even when the removal fails"
        );
    }

    #[tokio::test]
    async fn a_failed_watch_open_deletion_still_sweeps_the_remaining_rows() {
        let (cache, _dir) = open_cache();
        let prefix = Url::parse("mem:///dir/?release&7").unwrap();
        let address = |index| {
            let mut child = prefix.join(&format!("{index:03}")).unwrap();
            child.set_query(prefix.query());
            child
        };
        let row = encode_avail("v1");
        for index in 0..=256 {
            cache
                .put(&availability_index_key("p", &address(index)), &row)
                .unwrap();
        }
        let db = cache.status().unwrap().state_dir.join("index.sqlite");
        rusqlite::Connection::open(db)
            .unwrap()
            .execute_batch(
                "CREATE TRIGGER refuse_first_deletion BEFORE DELETE ON entries
                 WHEN OLD.resolved_target LIKE '%/000?release&7'
                 BEGIN SELECT RAISE(ABORT, 'first row is unwritable'); END;",
            )
            .unwrap();

        let error = SubtreeSweep::WatchOpen(&CancellationToken::new())
            .clear(&cache, "p", &generations(), &prefix)
            .unwrap_err();

        assert_eq!(error.code(), ErrorCode::StateRootUnavailable);
        assert_eq!(
            last_known_validator_impl(&cache, "p", &address(0))
                .await
                .as_deref(),
            Some("v1")
        );
        for index in [1, 256] {
            assert_eq!(
                last_known_validator_impl(&cache, "p", &address(index)).await,
                None,
                "row {index} must be removed despite the failure at row 0"
            );
        }
    }

    enum SubtreeOperation {
        WatchOpen,
        Lapsed,
        DeleteDirectory,
    }

    async fn assert_subtree_sweep_scope(operation: SubtreeOperation) {
        for prefix in [
            "mem:///dir",
            "mem:///dir/",
            "mem:/dir/",
            "mem://store/dir/",
            "mem://alice@store/dir/?release&7",
        ] {
            let (cache, _dir) = open_cache();
            let wrapper = wrapper_with_inner(
                cache.clone(),
                Arc::new(DirectoryMutationLayer {
                    on_mutation: Box::new(|_| {}),
                }),
            );
            let prefix = Url::parse(prefix).unwrap();
            let open = || {
                wrapper.watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: prefix.clone(),
                        options: Default::default(),
                    }),
                    None,
                )
            };
            // Seed after opening so only pulling Lapsed can invalidate these rows.
            let watch = if matches!(operation, SubtreeOperation::Lapsed) {
                Some(open().await.unwrap())
            } else {
                None
            };
            let hostless = prefix.host_str().is_none();
            let hosted = !hostless;
            let hosted_unpinned = hosted && prefix.query().is_none();
            let mut entries = Vec::new();
            for (address, covered) in [
                ("mem:///dir", hostless),
                ("mem:///dir/", hostless),
                ("mem:/dir", hostless),
                ("mem:/dir/child", hostless),
                ("mem:/dir?release&7#part", hostless),
                ("mem:///dir/child", hostless),
                ("mem:///dir/child?release&7", hostless),
                ("mem:///dir2/child", false),
                ("mem://store", false),
                ("mem://store/dir", hosted_unpinned),
                ("mem://store/dir?release&7", hosted),
                ("mem://bob@store/dir/?release&7", hosted),
                ("mem://bob@store/dir?release&7#part", hosted),
                ("mem://bob@store/dir/child", hosted_unpinned),
                ("mem://bob@store/dir/child?release&7", hosted),
                ("mem://store/dir/child?release&8", hosted_unpinned),
                ("mem://store/dir2/child?release&7", false),
                ("mem://storehouse/dir/child?release&7", false),
                ("mem://bob@other/dir/child?release&7", false),
                ("mem://store:7443/dir/child?release&7", false),
            ] {
                let address = Url::parse(address).unwrap();
                let key = seed_fallback(&cache, &address, "v1").await;
                let snapshot = snapshot_avail(&cache, "p", &address).await.unwrap();
                let (tee, start) =
                    TeeRegistration::register(wrapper.generations.clone(), &address).await;
                entries.push((address, key, snapshot, tee, start, covered));
            }
            // An authority can hold content even after its last availability row is gone.
            let body_only = Url::parse("mem://carol@store/dir/old?release&7").unwrap();
            let body_only_key = content_cache_key("p", &body_only, "older/revision?#tag");
            cache.put(&body_only_key, b"old").unwrap();

            match operation {
                SubtreeOperation::WatchOpen => drop(open().await.unwrap()),
                SubtreeOperation::Lapsed => {
                    assert!(matches!(
                        watch.unwrap().next().unwrap().unwrap(),
                        ChangeEvent::Lapsed { .. }
                    ));
                }
                SubtreeOperation::DeleteDirectory => wrapper
                    .delete_directory(
                        Request::new(DeleteDirectoryRequest {
                            address: prefix.clone(),
                            options: DeleteDirectoryOptions,
                        }),
                        None,
                    )
                    .await
                    .unwrap(),
            }

            let keep_bodies = matches!(operation, SubtreeOperation::WatchOpen);
            assert_eq!(
                cache.get(&body_only_key).unwrap().is_some(),
                keep_bodies || !hosted
            );
            for (address, key, snapshot, tee, start, covered) in entries {
                let fallback = last_known_validator_impl(&cache, "p", &address).await;
                assert_eq!(fallback.as_deref(), (!covered).then_some("v1"), "{address}");
                assert_eq!(tee.current() != start, covered, "generation at {address}");
                assert_eq!(
                    cache.get(&key).unwrap().is_some(),
                    keep_bodies || !covered,
                    "body at {address}"
                );
                if covered {
                    assert!(
                        cache
                            .entry(&availability_index_key("p", &address))
                            .unwrap()
                            .is_none(),
                        "availability row at {address}"
                    );
                    assert!(
                        !publish_observed_fill_async(&cache, "p", &address, &snapshot, "in-flight")
                            .await
                            .unwrap(),
                        "a pre-sweep snapshot must lose its publication at {address}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn watch_open_sweep_preserves_bodies_and_fences_only_covered_addresses() {
        assert_subtree_sweep_scope(SubtreeOperation::WatchOpen).await;
    }

    #[tokio::test]
    async fn lapsed_sweep_clears_only_covered_addresses() {
        assert_subtree_sweep_scope(SubtreeOperation::Lapsed).await;
    }

    #[tokio::test]
    async fn delete_directory_sweep_clears_only_covered_addresses() {
        assert_subtree_sweep_scope(SubtreeOperation::DeleteDirectory).await;
    }

    #[tokio::test]
    async fn reopening_a_watch_fences_rows_seeded_by_another_cache_handle() {
        let dir = tempfile::tempdir().unwrap();
        let config = CacheConfig::new(dir.path());
        let reader = AvailabilityCache::from_cache(Arc::new(Cache::open(config.clone()).unwrap()));
        let cache = Cache::open_with_options(
            config,
            CacheOptions {
                max_bytes: Some(64 * 1024),
                ..Default::default()
            },
        )
        .unwrap();
        let prefix = Url::parse("mem:///dir/").unwrap();
        let address = prefix.join("obj").unwrap();
        let fallback = availability_index_key("p", &address);
        let old_body = seed_fallback(&reader, &address, "v1").await;
        let before_open = snapshot_avail(&reader, "p", &address).await.unwrap();
        let wrapper = wrapper_with_inner(
            AvailabilityCache::from_cache(Arc::new(cache)),
            Arc::new(DirectoryMutationLayer {
                on_mutation: Box::new(|_| {}),
            }),
        );
        let open = || {
            wrapper.watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: prefix.clone(),
                    options: Default::default(),
                }),
                None,
            )
        };
        let _first = open().await.unwrap();
        assert!(reader.entry(&fallback).unwrap().is_none());
        seed_fallback(&reader, &address, "v1").await;
        assert_eq!(
            wrapper.last_known_validator(&address).await.as_deref(),
            Some("v1")
        );
        let after_open = snapshot_avail(&reader, "p", &address).await.unwrap();
        let _second = open().await.unwrap();
        assert!(reader.entry(&fallback).unwrap().is_none());
        assert!(
            !publish_observed_fill_async(&reader, "p", &address, &after_open, "v2")
                .await
                .unwrap()
        );

        // A post-open fill wins the live fallback. A late fill that holds the
        // old snapshot and proves the same validator must leave that body alone.
        let new_body = content_cache_key("p", &address, "v2");
        reader.put(&new_body, b"new bytes").unwrap();
        let fresh = snapshot_avail(&reader, "p", &address).await.unwrap();
        assert!(
            publish_observed_fill_async(&reader, "p", &address, &fresh, "v2")
                .await
                .unwrap()
        );
        assert_eq!(
            record_latest_impl(&reader, "p", &address, Some(before_open), "v2").await,
            PublishOutcome::Settled
        );
        assert_eq!(
            last_known_validator_impl(&reader, "p", &address)
                .await
                .as_deref(),
            Some("v2")
        );
        assert_eq!(
            reader.get(&new_body).unwrap().as_deref(),
            Some(b"new bytes".as_slice())
        );
        assert_eq!(
            reader.get(&old_body).unwrap().as_deref(),
            Some(b"old bytes".as_slice())
        );
    }

    #[tokio::test]
    async fn watched_object_clear_reclaims_the_body_named_by_its_row() {
        let (cache, _dir) = open_cache();
        let partition = "p";
        let address = Url::parse("mem:///watched").unwrap();
        let content_key = content_cache_key(partition, &address, "v1");
        cache
            .put(&content_key, b"warm unbudgeted body")
            .expect("seed body");
        let snapshot = snapshot_avail(&cache, partition, &address).await;
        let _ = record_latest_impl(&cache, partition, &address, snapshot, "v1").await;

        clear_watched_object(&cache, partition, &generations(), &address)
            .expect("watch invalidation");

        assert!(
            cache
                .get_entry_async(&content_key)
                .await
                .expect("lookup")
                .is_none(),
            "removing the only availability pointer must reclaim its content row"
        );
    }

    #[tokio::test]
    async fn a_dropped_subtree_clear_sweeps_children_and_a_disarmed_one_does_not() {
        for prefix in ["mem:///dir", "mem:///dir/"] {
            for disarm in [false, true] {
                let (cache, _dir) = open_cache();
                let generations = generations();
                let prefix = Url::parse(prefix).unwrap();
                let mut entries = Vec::new();
                for (address, covered) in [
                    ("mem:///dir/child", true),
                    ("mem:///dir/nested/child", true),
                    ("mem:///dir2/child", false),
                    ("mem:///dir", true),
                    ("mem:///dir/", true),
                ] {
                    let address = Url::parse(address).unwrap();
                    let seed = snapshot_avail(&cache, "p", &address).await;
                    let _ = record_latest_impl(&cache, "p", &address, seed, "v0").await;
                    let key = content_cache_key("p", &address, "v0");
                    cache.put(&key, b"cached body").expect("content fill");
                    let (registration, start) =
                        TeeRegistration::register(generations.clone(), &address).await;
                    entries.push((address, key, registration, start, covered));
                }

                let guard = SubtreeClear::arm(&cache, "p", &generations, &prefix);
                for (address, key, registration, start, _) in &entries {
                    assert_eq!(
                        last_known_validator_impl(&cache, "p", address).await,
                        Some("v0".to_string()),
                        "arming preserves availability rows"
                    );
                    assert!(
                        cache.get_entry_async(key).await.expect("lookup").is_some(),
                        "arming preserves content rows"
                    );
                    assert_eq!(registration.current(), *start, "arming does not fence");
                }

                if disarm {
                    guard.disarm();
                } else {
                    drop(guard);
                }

                for (address, key, registration, start, covered) in &entries {
                    let swept = *covered && !disarm;
                    assert_eq!(
                        last_known_validator_impl(&cache, "p", address).await,
                        if swept { None } else { Some("v0".to_string()) },
                        "availability: prefix={prefix}, address={address}, disarm={disarm}"
                    );
                    assert_eq!(
                        cache.get_entry_async(key).await.expect("lookup").is_none(),
                        swept,
                        "content: prefix={prefix}, address={address}, disarm={disarm}"
                    );
                    assert_eq!(
                        registration.current() != *start,
                        swept,
                        "generation: prefix={prefix}, address={address}, disarm={disarm}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn a_redirected_directory_copy_completion_sweeps_children_filled_in_the_window() {
        let (cache, _dir) = open_cache();
        let new_bytes = b"copied v2 bytes".to_vec();
        let wrapper = wrapper_with_inner(
            cache.clone(),
            Arc::new(RedirectingDirectoryCopyLayer {
                steps: AtomicUsize::new(0),
                bytes: new_bytes.clone(),
            }),
        );
        let dst = Url::parse("mem:///dst").unwrap();
        let child = Url::parse("mem:///dst/child").unwrap();
        let sibling = Url::parse("mem:///dst2/child").unwrap();
        let step = wrapper
            .copy(
                Request::new(CopyRequest {
                    source: Url::parse("mem:///src").unwrap(),
                    destination: dst.clone(),
                    options: CopyOptions::default(),
                }),
                None,
            )
            .await
            .expect("start the redirected directory copy");
        assert!(matches!(step, WriteStep::Redirects(_)));

        // A read fills the child while the directory copy is still in flight.
        // Completion must invalidate this fill even when stat is unavailable.
        let child_key = seed_fallback(&cache, &child, "v1").await;
        let sibling_key = seed_fallback(&cache, &sibling, "v1").await;
        let (registration, start) =
            TeeRegistration::register(wrapper.generations.clone(), &child).await;
        let continuation = || {
            Request::new(ContinueWriteRequest {
                address: dst.clone(),
                redirects: WriteRedirectBatch {
                    continuation: Vec::new(),
                    redirects: Vec::new(),
                },
                results: RedirectResultBatch {
                    results: Vec::new(),
                },
            })
        };

        let step = wrapper
            .continue_write(continuation(), None)
            .await
            .expect("continue the redirected copy");
        assert!(matches!(step, WriteStep::Redirects(_)));
        assert_eq!(
            last_known_validator_impl(&cache, "p", &child).await,
            Some("v1".to_string()),
            "a mid-flight continuation preserves the child's availability row"
        );
        assert!(
            cache.get_entry_async(&child_key).await.unwrap().is_some(),
            "a mid-flight continuation preserves the child's content"
        );
        assert_eq!(registration.current(), start, "Redirects must not fence");

        let step = wrapper
            .continue_write(continuation(), None)
            .await
            .expect("finish the redirected copy");
        assert!(matches!(step, WriteStep::Done(_)));
        assert_eq!(
            last_known_validator_impl(&cache, "p", &child).await,
            None,
            "completion clears the child's pre-copy validator"
        );
        assert!(
            cache.get_entry_async(&child_key).await.unwrap().is_none(),
            "completion reclaims the child's pre-copy content"
        );
        assert_ne!(registration.current(), start, "Done fences child fills");
        assert_eq!(
            last_known_validator_impl(&cache, "p", &sibling).await,
            Some("v1".to_string()),
            "the sibling prefix keeps its validator"
        );
        assert!(cache.get_entry_async(&sibling_key).await.unwrap().is_some());

        let mut request = Request::new(ReadRequest {
            address: child.clone(),
            options: ReadOptions::default(),
        });
        request
            .extensions
            .insert(READ_TO_BYTES_EXTENSION, Vec::new());
        let result = wrapper
            .read(request, None)
            .await
            .expect("read during stat outage");
        let ReadResult::Bytes { bytes, .. } = result else {
            panic!("the read must return bytes");
        };
        assert_eq!(
            bytes, new_bytes,
            "the read reaches the copied backend content"
        );
        assert_ne!(
            bytes, b"old bytes",
            "the pre-copy fallback must not be served"
        );
    }

    #[tokio::test]
    async fn a_midflight_continue_write_with_results_sweeps_children_before_abandonment() {
        let (cache, _dir) = open_cache();
        let new_bytes = b"copied v2 bytes".to_vec();
        let inner = Arc::new(RedirectingDirectoryCopyLayer {
            steps: AtomicUsize::new(0),
            bytes: new_bytes.clone(),
        });
        let wrapper = wrapper_with_inner(cache.clone(), inner.clone());
        let dst = Url::parse("mem:///dst").unwrap();
        let child = Url::parse("mem:///dst/child").unwrap();
        let sibling = Url::parse("mem:///dst2/child").unwrap();
        let dst_key = seed_fallback(&cache, &dst, "v1").await;
        let child_key = seed_fallback(&cache, &child, "v1").await;
        let sibling_key = seed_fallback(&cache, &sibling, "v1").await;
        let (registration, start) =
            TeeRegistration::register(wrapper.generations.clone(), &child).await;
        let (sibling_registration, sibling_start) =
            TeeRegistration::register(wrapper.generations.clone(), &sibling).await;
        let expires_at = std::time::SystemTime::now() + std::time::Duration::from_secs(60);

        // The previous batch wrote the child. Abandon the operation after the
        // next Redirects step, without reaching a terminal Done or error.
        let step = wrapper
            .continue_write(
                Request::new(ContinueWriteRequest {
                    address: dst.clone(),
                    redirects: WriteRedirectBatch {
                        continuation: b"copy".to_vec(),
                        redirects: vec![WriteRedirect {
                            request: HttpRequest {
                                method: "PUT".to_string(),
                                url: "https://storage.test/dst/child".to_string(),
                                headers: Vec::new(),
                            },
                            body_source: RedirectBodySource::Inline(new_bytes.clone()),
                            result_capture: ResultCapture::default(),
                            expires_at,
                            scope: RedirectScope {
                                physical_url_prefix: "https://storage.test/dst/".to_string(),
                                operations: AccessOps {
                                    write: true,
                                    ..Default::default()
                                },
                                expires_at,
                                credential: RedirectCredential::None,
                            },
                            audit_id: String::new(),
                            policy_epoch: 0,
                        }],
                    },
                    results: RedirectResultBatch {
                        results: vec![RedirectResult {
                            status_code: 200,
                            captured_headers: Vec::new(),
                            captured_body: Vec::new(),
                        }],
                    },
                }),
                None,
            )
            .await
            .expect("continue after a redirected child write");
        assert!(matches!(step, WriteStep::Redirects(_)));
        drop(step);
        assert_eq!(inner.steps.load(Ordering::SeqCst), 1);

        assert_eq!(last_known_validator_impl(&cache, "p", &child).await, None);
        assert!(cache.get_entry_async(&child_key).await.unwrap().is_none());
        assert_ne!(
            registration.current(),
            start,
            "the batch fences child fills"
        );
        assert_eq!(
            last_known_validator_impl(&cache, "p", &dst).await,
            Some("v1".to_string()),
            "Redirects preserves the exact object's availability row"
        );
        assert!(cache.get_entry_async(&dst_key).await.unwrap().is_some());
        assert_eq!(
            last_known_validator_impl(&cache, "p", &sibling).await,
            Some("v1".to_string()),
            "the sibling prefix keeps its validator"
        );
        assert!(cache.get_entry_async(&sibling_key).await.unwrap().is_some());
        assert_eq!(sibling_registration.current(), sibling_start);

        let mut request = Request::new(ReadRequest {
            address: child,
            options: ReadOptions::default(),
        });
        request
            .extensions
            .insert(READ_TO_BYTES_EXTENSION, Vec::new());
        let result = wrapper
            .read(request, None)
            .await
            .expect("read after abandonment during stat outage");
        let ReadResult::Bytes { bytes, .. } = result else {
            panic!("the read must return bytes");
        };
        assert_eq!(bytes, new_bytes);
        assert_ne!(
            bytes, b"old bytes",
            "the pre-copy fallback must not be served"
        );
    }

    #[tokio::test]
    async fn abandoning_executed_directory_copy_redirects_preserves_the_destination() {
        // The completion case proves the same staged bytes become visible only
        // through Done; the abandonment case never calls continue_write again.
        for complete in [false, true] {
            let (cache, _dir) = open_cache();
            let dst = Url::parse("mem:///dst").unwrap();
            let children = [
                Url::parse("mem:///dst/child").unwrap(),
                Url::parse("mem:///dst/nested/child").unwrap(),
            ];
            let mut published = HashMap::new();
            for address in std::iter::once(&dst).chain(children.iter()) {
                let mut info = cached_object_info(address.clone(), 9, Some("v1".to_string()));
                if address == &dst {
                    info.kind = ObjectKind::Directory;
                    info.size = None;
                }
                published.insert(address.clone(), (info, b"old bytes".to_vec()));
            }
            let before = published.clone();
            let inner = Arc::new(StagingDirectoryCopyLayer {
                destination: dst.clone(),
                published: Mutex::new(published),
                staged: Mutex::new(HashMap::new()),
                steps: AtomicUsize::new(0),
            });
            let wrapper = wrapper_with_inner(cache.clone(), inner.clone());
            let step = wrapper
                .copy(
                    Request::new(CopyRequest {
                        source: Url::parse("mem:///src").unwrap(),
                        destination: dst.clone(),
                        options: CopyOptions::default(),
                    }),
                    None,
                )
                .await
                .expect("start the staged directory copy");
            let WriteStep::Redirects(initial) = step else {
                panic!("copy must request a continuation");
            };
            let mut cached = Vec::new();
            for address in std::iter::once(&dst).chain(children.iter()) {
                let key = seed_fallback(&cache, address, "v1").await;
                cached.push((address.clone(), key));
            }
            let mut registrations = Vec::new();
            for child in &children {
                registrations
                    .push(TeeRegistration::register(wrapper.generations.clone(), child).await);
            }

            let step = wrapper
                .continue_write(
                    Request::new(ContinueWriteRequest {
                        address: dst.clone(),
                        redirects: initial,
                        results: RedirectResultBatch {
                            results: Vec::new(),
                        },
                    }),
                    None,
                )
                .await
                .expect("obtain the child transfers");
            let WriteStep::Redirects(batch) = step else {
                panic!("continue_write must return the staging transfers");
            };
            assert_eq!(batch.redirects.len(), children.len());
            let results = RedirectResultBatch {
                results: batch
                    .redirects
                    .iter()
                    .map(|redirect| inner.execute_redirect(redirect))
                    .collect(),
            };
            {
                let staged = inner.staged.lock().unwrap();
                assert_eq!(
                    staged.len(),
                    children.len(),
                    "the returned batch actually ran"
                );
                for child in &children {
                    assert_eq!(staged[child], b"staged v2 bytes");
                }
            }
            if complete {
                let step = wrapper
                    .continue_write(
                        Request::new(ContinueWriteRequest {
                            address: dst.clone(),
                            redirects: batch,
                            results,
                        }),
                        None,
                    )
                    .await
                    .expect("publish the staged directory copy");
                assert!(matches!(step, WriteStep::Done(_)));
            } else {
                // Abandon after executing every returned redirect, with no
                // further continuation to perform cache cleanup or publish.
                drop((batch, results));
                assert_eq!(*inner.published.lock().unwrap(), before);
            }
            assert_eq!(
                inner.steps.load(Ordering::SeqCst),
                if complete { 2 } else { 1 }
            );
            let expected_etag = if complete { "v2" } else { "v1" };
            let expected_bytes: &[u8] = if complete {
                b"staged v2 bytes"
            } else {
                b"old bytes"
            };
            for (address, key) in &cached {
                let info = inner
                    .stat(
                        Request::new(StatRequest {
                            address: address.clone(),
                            options: StatOptions::default(),
                        }),
                        None,
                    )
                    .await
                    .unwrap();
                assert_eq!(info.etag.as_deref(), Some(expected_etag));
                assert_eq!(
                    last_known_validator_impl(&cache, "p", address).await,
                    if complete {
                        None
                    } else {
                        Some("v1".to_string())
                    }
                );
                assert_eq!(
                    cache.get_entry_async(key).await.unwrap().is_some(),
                    !complete
                );
            }
            for (registration, start) in &registrations {
                assert_eq!(registration.current() != *start, complete);
            }
            for child in &children {
                let read_request = || {
                    Request::new(ReadRequest {
                        address: child.clone(),
                        options: ReadOptions::default(),
                    })
                };
                let ReadResult::Bytes { bytes, .. } =
                    inner.read(read_request(), None).await.unwrap()
                else {
                    panic!("backend reads must return published bytes");
                };
                assert_eq!(bytes, expected_bytes);
                let mut request = read_request();
                request
                    .extensions
                    .insert(READ_TO_BYTES_EXTENSION, Vec::new());
                let ReadResult::Bytes { bytes, .. } = wrapper.read(request, None).await.unwrap()
                else {
                    panic!("cached reads must return published bytes");
                };
                assert_eq!(bytes, expected_bytes);
            }
        }
    }

    #[tokio::test]
    async fn a_single_object_continue_write_completion_clears_only_its_own_row() {
        let (cache, _dir) = open_cache();
        let wrapper = wrapper_with_inner(
            cache.clone(),
            Arc::new(DirectoryMutationLayer {
                on_mutation: Box::new(|_| {}),
            }),
        );
        let object = Url::parse("mem:///obj").unwrap();
        let sibling = Url::parse("mem:///object").unwrap();
        let object_key = seed_fallback(&cache, &object, "v1").await;
        let sibling_key = seed_fallback(&cache, &sibling, "v1").await;
        let (registration, start) =
            TeeRegistration::register(wrapper.generations.clone(), &sibling).await;

        let step = wrapper
            .continue_write(
                Request::new(ContinueWriteRequest {
                    address: object.clone(),
                    redirects: WriteRedirectBatch {
                        continuation: Vec::new(),
                        redirects: Vec::new(),
                    },
                    results: RedirectResultBatch {
                        results: Vec::new(),
                    },
                }),
                None,
            )
            .await
            .expect("finish the single-object write");
        assert!(matches!(step, WriteStep::Done(_)));
        assert_eq!(last_known_validator_impl(&cache, "p", &object).await, None);
        assert!(cache.get_entry_async(&object_key).await.unwrap().is_none());
        assert_eq!(
            last_known_validator_impl(&cache, "p", &sibling).await,
            Some("v1".to_string()),
            "a shared string prefix does not make another object a child"
        );
        assert!(cache.get_entry_async(&sibling_key).await.unwrap().is_some());
        assert_eq!(registration.current(), start, "the sibling is not fenced");
    }

    #[tokio::test]
    async fn watch_open_fences_a_pending_redirect_restore() {
        let (cache, _dir) = open_cache();
        let inner = Arc::new(PausingContinueWriteLayer {
            redirects: true,
            entered: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let wrapper = wrapper_with_inner(cache.clone(), inner.clone());
        let destination = Url::parse("mem:///dst").unwrap();
        let destination_key = seed_fallback(&cache, &destination, "v1").await;
        let mut continuation = wrapper.continue_write(
            Request::new(ContinueWriteRequest {
                address: destination.clone(),
                redirects: WriteRedirectBatch {
                    continuation: Vec::new(),
                    redirects: Vec::new(),
                },
                results: RedirectResultBatch {
                    results: Vec::new(),
                },
            }),
            None,
        );

        tokio::select! {
            _ = inner.entered.notified() => {}
            _ = &mut continuation => panic!("the continuation must pause inside the backend"),
        }
        let _watch = wrapper
            .watch_directory(
                Request::new(WatchDirectoryRequest {
                    prefix: destination.join(".").unwrap(),
                    options: Default::default(),
                }),
                None,
            )
            .await
            .unwrap();
        inner.resume.notify_one();
        assert!(matches!(
            continuation.await.unwrap(),
            WriteStep::Redirects(_)
        ));
        assert_eq!(
            last_known_validator_impl(&cache, "p", &destination).await,
            None
        );
        assert!(
            cache
                .get_entry_async(&destination_key)
                .await
                .unwrap()
                .is_some()
        );
    }

    async fn assert_interrupted_continue_write_sweeps_children(drop_future: bool) {
        let (cache, _dir) = open_cache();
        let inner = Arc::new(PausingContinueWriteLayer {
            redirects: false,
            entered: tokio::sync::Notify::new(),
            resume: tokio::sync::Notify::new(),
        });
        let wrapper = wrapper_with_inner(cache.clone(), inner.clone());
        let destination = Url::parse("mem:///dst").unwrap();
        let destination_key = seed_fallback(&cache, &destination, "v1").await;
        let mut continuation = wrapper.continue_write(
            Request::new(ContinueWriteRequest {
                address: destination.clone(),
                redirects: WriteRedirectBatch {
                    continuation: Vec::new(),
                    redirects: Vec::new(),
                },
                results: RedirectResultBatch {
                    results: Vec::new(),
                },
            }),
            None,
        );

        // Reach the pending inner call before dropping the owning future or
        // allowing it to return an error. Neither path reaches the Done sweep.
        tokio::select! {
            _ = inner.entered.notified() => {}
            _ = &mut continuation => panic!("the continuation must pause inside the backend"),
        }
        assert_eq!(
            last_known_validator_impl(&cache, "p", &destination).await,
            None,
            "the write-ahead clear runs before the backend call"
        );
        assert!(
            cache
                .get_entry_async(&destination_key)
                .await
                .unwrap()
                .is_some(),
            "the mutation guard retains the superseded body until completion or drop"
        );

        let mut entries = Vec::new();
        for (address, affected) in [
            ("mem:///dst/child", true),
            ("mem:///dst/nested/child", true),
            ("mem:///dst2/child", false),
        ] {
            let address = Url::parse(address).unwrap();
            let key = seed_fallback(&cache, &address, "v1").await;
            let (registration, start) =
                TeeRegistration::register(wrapper.generations.clone(), &address).await;
            entries.push((address, key, registration, start, affected));
        }

        if drop_future {
            drop(continuation);
        } else {
            inner.resume.notify_one();
            let error = continuation
                .await
                .expect_err("the backend continuation fails");
            assert_eq!(error.code(), ErrorCode::Transient);
            assert_eq!(error.message(), "continuation failed");
        }

        assert_eq!(
            last_known_validator_impl(&cache, "p", &destination).await,
            None
        );
        assert!(
            cache
                .get_entry_async(&destination_key)
                .await
                .unwrap()
                .is_none(),
            "the abandoned mutation reclaims its own superseded content"
        );
        for (address, key, registration, start, affected) in entries {
            assert_eq!(
                last_known_validator_impl(&cache, "p", &address).await,
                if affected {
                    None
                } else {
                    Some("v1".to_string())
                },
                "availability: address={address}, drop_future={drop_future}"
            );
            assert_eq!(
                cache.get_entry_async(&key).await.unwrap().is_none(),
                affected,
                "content: address={address}, drop_future={drop_future}"
            );
            assert_eq!(
                registration.current() != start,
                affected,
                "generation: address={address}, drop_future={drop_future}"
            );
        }
    }

    #[tokio::test]
    async fn an_inner_continue_write_error_sweeps_children() {
        assert_interrupted_continue_write_sweeps_children(false).await;
    }

    #[tokio::test]
    async fn a_dropped_continue_write_future_sweeps_children() {
        assert_interrupted_continue_write_sweeps_children(true).await;
    }

    #[tokio::test]
    async fn directory_mutations_repeat_subtree_sweeps_after_a_row_clear_error() {
        for operation in ["copy", "rename", "delete_directory", "continue_write"] {
            for fail_row_clear in [false, true] {
                let (cache, dir) = open_cache();
                let mutation_cache = cache.clone();
                let index_path = ovstorage_cache::CacheConfig::new(dir.path().join("cache"))
                    .state_dir()
                    .join("index.sqlite");
                let inner = Arc::new(DirectoryMutationLayer {
                    on_mutation: Box::new(move |address| {
                        if !fail_row_clear {
                            return;
                        }
                        // Recreate the row after the write-ahead clear, then
                        // reject both tombstoning and removal of this row only.
                        let key = availability_index_key("p", address);
                        mutation_cache
                            .put(&key, &encode_avail("v1"))
                            .expect("recreate directory availability row");
                        let side =
                            rusqlite::Connection::open(&index_path).expect("side connection");
                        side.execute_batch(
                            "CREATE TABLE blocked_row (key TEXT PRIMARY KEY); \
                             CREATE TRIGGER block_row_insert BEFORE INSERT ON entries \
                             WHEN NEW.resolved_target IN (SELECT key FROM blocked_row) \
                             BEGIN SELECT RAISE(ABORT, 'blocked row clear'); END; \
                             CREATE TRIGGER block_row_update BEFORE UPDATE OF cas_key ON entries \
                             WHEN OLD.resolved_target IN (SELECT key FROM blocked_row) \
                             BEGIN SELECT RAISE(ABORT, 'blocked row clear'); END; \
                             CREATE TRIGGER block_row_delete BEFORE DELETE ON entries \
                             WHEN OLD.resolved_target IN (SELECT key FROM blocked_row) \
                             BEGIN SELECT RAISE(ABORT, 'blocked row clear'); END;",
                        )
                        .expect("install row-clear failure triggers");
                        side.execute("INSERT INTO blocked_row (key) VALUES (?1)", [&key])
                            .expect("select the directory row to block");
                    }),
                });
                let wrapper = wrapper_with_inner(cache.clone(), inner);
                let mut entries = Vec::new();
                for (address, affected) in [
                    ("mem:///dest/child", true),
                    ("mem:///src/child", operation == "rename"),
                    ("mem:///dest2/child", false),
                ] {
                    let address = Url::parse(address).unwrap();
                    let key = seed_fallback(&cache, &address, "v1").await;
                    let (registration, start) =
                        TeeRegistration::register(wrapper.generations.clone(), &address).await;
                    entries.push((address, key, registration, start, affected));
                }

                let source = Url::parse("mem:///src").unwrap();
                let destination = Url::parse("mem:///dest").unwrap();
                let result = match operation {
                    "continue_write" => wrapper
                        .continue_write(
                            Request::new(ContinueWriteRequest {
                                address: destination,
                                redirects: WriteRedirectBatch {
                                    continuation: Vec::new(),
                                    redirects: Vec::new(),
                                },
                                results: RedirectResultBatch {
                                    results: Vec::new(),
                                },
                            }),
                            None,
                        )
                        .await
                        .map(|_| ()),
                    "copy" => wrapper
                        .copy(
                            Request::new(CopyRequest {
                                source,
                                destination,
                                options: CopyOptions::default(),
                            }),
                            None,
                        )
                        .await
                        .map(|_| ()),
                    "rename" => {
                        wrapper
                            .rename(
                                Request::new(RenameRequest {
                                    source,
                                    destination,
                                    options: RenameOptions::default(),
                                }),
                                None,
                            )
                            .await
                    }
                    "delete_directory" => {
                        wrapper
                            .delete_directory(
                                Request::new(DeleteDirectoryRequest {
                                    address: destination,
                                    options: DeleteDirectoryOptions,
                                }),
                                None,
                            )
                            .await
                    }
                    _ => unreachable!(),
                };
                if fail_row_clear {
                    let error = result.expect_err("the row clear fails after backend success");
                    assert_eq!(error.code(), ErrorCode::StateRootUnavailable);
                    assert_eq!(error.message(), "blocked row clear");
                } else {
                    result.expect("the mutation and both invalidations succeed");
                }

                for (address, key, registration, start, affected) in entries {
                    let sweeps = if affected {
                        if fail_row_clear { 2 } else { 1 }
                    } else {
                        0
                    };
                    assert_eq!(
                        registration.current(),
                        start + sweeps,
                        "{operation}: {address}: row failure={fail_row_clear}: \
                         an armed guard repeats the explicit subtree sweep"
                    );
                    assert_eq!(
                        last_known_validator_impl(&cache, "p", &address).await,
                        if affected {
                            None
                        } else {
                            Some("v1".to_string())
                        },
                        "{operation}: {address}: row failure={fail_row_clear}"
                    );
                    assert_eq!(
                        cache.get_entry_async(&key).await.expect("lookup").is_none(),
                        affected,
                        "{operation}: {address}: row failure={fail_row_clear}"
                    );
                }
            }
        }
    }

    #[tokio::test]
    async fn a_failed_subtree_sweep_still_fences_and_still_sweeps_content() {
        // A subtree invalidation does three things, and a `?` between them
        // skips the rest. Both later steps are asserted here:
        //
        //  - the generation bump, the only step that reaches a read tee
        //    already streaming a child. Without it the tee's generation check
        //    passes, its read-start snapshot still matches the child's
        //    untouched row, and its commit republishes the validator of an
        //    object the caller just deleted.
        //  - the content sweep, which a `?` on the availability sweep skips.
        //
        // Only the AVAILABILITY sweep is made to fail, via a trigger on that
        // key namespace. A read-only cache would fail both, and then the
        // content assertion could not tell a `?` from running both.
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = AvailabilityCache::from_cache(Arc::new(
            Cache::open(CacheConfig {
                cache_root: dir.path().join("cache"),
            })
            .expect("cache opens"),
        ));
        let partition = "p";
        let parent = Url::parse("mem:///dir/").unwrap();
        let child = Url::parse("mem:///dir/child").unwrap();

        let seed = snapshot_avail(&cache, partition, &child).await;
        let _ = record_latest_impl(&cache, partition, &child, seed, "v0").await;
        let content_key = content_cache_key(partition, &child, "v0");
        cache
            .put(&content_key, b"child-body")
            .expect("content fill");

        let generations = generations();
        let (registration, start) = TeeRegistration::register(generations.clone(), &child).await;

        // Refuse deletes in the availability namespace only. A second
        // connection is enough: triggers are schema-level, and the cache's own
        // connection sees it on its next statement.
        let side = rusqlite::Connection::open(
            ovstorage_cache::CacheConfig::new(dir.path().join("cache"))
                .state_dir()
                .join("index.sqlite"),
        )
        .expect("side connection");
        side.execute_batch(
            "CREATE TRIGGER block_availability BEFORE DELETE ON entries \
             WHEN OLD.resolved_target LIKE 'p' || char(6) || '%' \
             BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
        )
        .expect("install trigger");
        drop(side);

        let swept = clear_subtree_impl(&cache, partition, &generations, &parent);

        assert!(
            swept.is_err(),
            "the premise of this test is that the availability sweep could not run"
        );
        assert_ne!(
            registration.current(),
            start,
            "an in-flight read under the subtree must be fenced even when a sweep fails"
        );
        assert!(
            cache
                .get_entry_async(&content_key)
                .await
                .expect("lookup")
                .is_none(),
            "the content sweep must still run when the availability sweep failed"
        );
    }
}

#[cfg(test)]
#[allow(
    clippy::disallowed_methods,
    reason = "test fixtures seed the cache directly"
)]
mod off_runtime_tests {
    //! Which index removals on async paths run on the blocking pool, and which
    //! must not.
    //!
    //! Two halves. The first starves the blocking pool: a passing functional
    //! test cannot show a hop, because the removal produces the same rows
    //! either way, so the runtime is built with exactly one blocking thread and
    //! that thread is occupied — anything that hops has to wait for it and
    //! anything that runs inline finishes immediately.
    //!
    //! The second half is the other direction, and it is the one the hops
    //! answer to: the removals that must stay inline are the ones whose step
    //! has to be indivisible from what precedes it. A future is droppable only
    //! where it yields, so these poll by hand and inspect the cache at every
    //! yield — see [`dropped_at_an_unprotected_yield`] and the test on
    //! [`remove_index_off_runtime`].
    use super::*;
    use ovstorage_cache::CompareAndPutPhase;
    use std::future::Future;
    use std::sync::mpsc;
    use std::task::{Context, Waker};
    use std::time::Duration;

    fn open_cache() -> (Arc<AvailabilityCache>, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let cache = Cache::open(CacheConfig {
            cache_root: dir.path().join("cache"),
        })
        .expect("cache opens");
        (AvailabilityCache::from_cache(Arc::new(cache)), dir)
    }

    fn one_blocking_thread() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .expect("runtime builds")
    }

    /// Occupy the runtime's only blocking thread until the returned sender is
    /// used, and return a handle that resolves once it is released.
    async fn occupy_blocking_pool() -> (mpsc::Sender<()>, tokio::task::JoinHandle<()>) {
        let (release, wait) = mpsc::channel::<()>();
        let (started, running) = mpsc::channel::<()>();
        let occupier = tokio::task::spawn_blocking(move || {
            started.send(()).expect("the test is still waiting");
            let _ = wait.recv();
        });
        running.recv().expect("the blocking thread starts");
        (release, occupier)
    }

    #[test]
    fn dropping_a_queued_mutation_sweep_preserves_later_fills() {
        let runtime = one_blocking_thread();
        let (cache, _dir) = open_cache();
        runtime.block_on(async {
            let prefix = Url::parse("mem://store/dir/").unwrap();
            let key = availability_index_key("p", &prefix.join("child").unwrap());
            cache.put(&key, &encode_avail("old")).unwrap();
            let guard = SubtreeClear::arm(&cache, "p", &Arc::new(Mutex::default()), &prefix);
            let (release, occupier) = occupy_blocking_pool().await;
            let mut sweep = Box::pin(guard.sweep(SubtreeSweep::Invalidate));
            assert!(futures::poll!(&mut sweep).is_pending());
            assert!(cache.entry(&key).unwrap().is_some());
            drop(sweep);
            drop(guard);
            assert!(cache.entry(&key).unwrap().is_none());

            let fresh = encode_avail("new");
            cache.put(&key, &fresh).unwrap();
            release.send(()).unwrap();
            occupier.await.unwrap();
            // On this pool the queued sweep runs before the following lookup.
            assert_eq!(
                cache.get_entry_async(&key).await.unwrap().unwrap().bytes,
                fresh
            );
        });
    }

    #[test]
    fn remove_index_off_runtime_waits_for_a_blocking_thread() {
        let runtime = one_blocking_thread();
        let (cache, _dir) = open_cache();
        runtime.block_on(async {
            let (release, occupier) = occupy_blocking_pool().await;
            let key = availability_index_key("p", &Url::parse("mem:///obj").unwrap());
            let mut removal = Box::pin(remove_index_off_runtime(&cache, &key));

            assert!(
                tokio::time::timeout(Duration::from_millis(250), &mut removal)
                    .await
                    .is_err(),
                "the removal completed while the blocking pool was fully occupied, \
                 so it ran on the runtime worker instead of hopping"
            );

            release.send(()).expect("the occupier is still waiting");
            occupier.await.expect("the occupier finishes");
            removal
                .await
                .expect("the removal completes once a thread frees");
        });
    }

    #[test]
    fn a_publish_that_falls_back_to_removal_waits_for_a_blocking_thread() {
        // The removal reached through a call site rather than the helper
        // directly: `settled_by_removal` is what `record_latest_impl` uses on
        // both of its fail-safe exits.
        let runtime = one_blocking_thread();
        let (cache, _dir) = open_cache();
        runtime.block_on(async {
            let address = Url::parse("mem:///obj").unwrap();
            let key = availability_index_key("p", &address);
            let (release, occupier) = occupy_blocking_pool().await;
            let mut settled = Box::pin(settled_by_removal(&cache, &address, &key));

            assert!(
                tokio::time::timeout(Duration::from_millis(250), &mut settled)
                    .await
                    .is_err(),
                "the fail-safe removal completed while the blocking pool was fully \
                 occupied, so it ran on the runtime worker instead of hopping"
            );

            release.send(()).expect("the occupier is still waiting");
            occupier.await.expect("the occupier finishes");
            assert_eq!(settled.await, PublishOutcome::Settled);
        });
    }

    /// A bound on the hand-driven polling below. Each iteration sleeps a
    /// millisecond, so this is seconds of grace for a `spawn_blocking` hop to
    /// come back, and a bounded failure rather than a hung test if it never
    /// does.
    const MAX_POLLS: usize = 5_000;

    /// Poll `future` by hand and drop it at the first point it yields with
    /// `unprotected` reporting true — durable state already changed and the
    /// step that keeps it reachable not yet run. Reports whether such a point
    /// exists.
    ///
    /// This is the whole question a hop raises. A future can only be dropped
    /// where it yields, so a step that runs with no await between it and the
    /// thing that protects it is indivisible from the caller's point of view,
    /// and one that awaits is not. `false` here means the step ran to
    /// completion without ever exposing the intermediate state — the property
    /// the inline `remove_index` calls exist to hold.
    async fn dropped_at_an_unprotected_yield<F: Future>(
        future: F,
        unprotected: impl Fn() -> bool,
    ) -> bool {
        let mut future = Box::pin(future);
        // A no-op waker: nothing reschedules this future, so the loop below is
        // the only thing driving it, which is what makes every yield point
        // observable.
        let mut context = Context::from_waker(Waker::noop());
        for _ in 0..MAX_POLLS {
            if future.as_mut().poll(&mut context).is_ready() {
                return false;
            }
            if unprotected() {
                drop(future);
                return true;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        panic!("the future under test never completed");
    }

    /// The validator the availability row names, read synchronously so a yield
    /// predicate can call it.
    fn row_names(cache: &Cache, partition: &str, address: &Url) -> Option<String> {
        cache
            .get_entry(&availability_index_key(partition, address))
            .ok()
            .flatten()
            .and_then(|object| parse_avail(&object.bytes))
    }

    fn body_present(cache: &Cache, partition: &str, address: &Url, etag: &str) -> bool {
        cache
            .get_entry(&content_cache_key(partition, address, etag))
            .ok()
            .flatten()
            .is_some()
    }

    #[test]
    fn an_unpolled_publish_drops_its_guard_before_any_swap_can_start() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime builds");
        let (cache, _dir) = open_cache();
        runtime.block_on(async {
            let partition = "p";
            let address = Url::parse("mem:///unpolled-publish").unwrap();
            let seed = snapshot_avail(&cache, partition, &address).await;
            let _ = record_latest_impl(&cache, partition, &address, seed, "v1").await;
            cache
                .put(&content_cache_key(partition, &address, "v1"), b"old body")
                .expect("the superseded body stores");

            let snapshot = snapshot_avail(&cache, partition, &address).await;
            let proof = ProvenValidator::proved(&cached_object_info(
                address.clone(),
                8,
                Some("v2".to_string()),
            ))
            .expect("a read result with a validator");
            let guard = ReadGuard::arm(&cache, partition, &address, &proof, snapshot.as_deref());
            let publish = record_latest_guarded_impl(
                &cache,
                partition,
                &address,
                snapshot,
                "v2",
                Some(guard),
            );

            drop(publish);

            assert_eq!(
                row_names(&cache, partition, &address),
                None,
                "dropping before the first poll must clear the superseded availability row"
            );
            assert!(
                !body_present(&cache, partition, &address, "v1"),
                "the unpolled future's guard must reclaim the superseded body"
            );
        });
    }

    #[test]
    fn a_publish_detached_on_either_side_of_its_swap_completes_cleanup() {
        // Pause the blocking task on either side of its guarded write. Once
        // spawned, the task owns the guard, so dropping the async caller must
        // let it finish the publish, superseded-body prune and disarm.
        let runtime = tokio::runtime::Runtime::new().expect("runtime builds");
        runtime.block_on(async {
            for paused_phase in [CompareAndPutPhase::Observed, CompareAndPutPhase::Published] {
                let (cache, _dir) = open_cache();
                let partition = "p";
                let address =
                    Url::parse(&format!("mem:///cancelled-publish/{paused_phase:?}")).unwrap();

                // A first validator with a body, so the publish below has a
                // real content row to prune.
                let seed = snapshot_avail(&cache, partition, &address).await;
                let _ = record_latest_impl(&cache, partition, &address, seed, "v1").await;
                cache
                    .put(&content_cache_key(partition, &address, "v1"), b"old body")
                    .expect("the superseded body stores");

                let snapshot = snapshot_avail(&cache, partition, &address).await;
                let proof = ProvenValidator::proved(&cached_object_info(
                    address.clone(),
                    8,
                    Some("v2".to_string()),
                ))
                .expect("a read result with a validator");
                let guard =
                    ReadGuard::arm(&cache, partition, &address, &proof, snapshot.as_deref());

                let key = availability_index_key(partition, &address);
                let seam_key = key.clone();
                let (paused_tx, paused_rx) = mpsc::channel();
                let (release_tx, release_rx) = mpsc::channel();
                let release_rx = Arc::new(Mutex::new(release_rx));
                cache.set_compare_and_put_seam(Arc::new(move |target, phase| {
                    if target == seam_key && phase == paused_phase {
                        paused_tx
                            .send(())
                            .expect("the test is waiting at this swap phase");
                        release_rx
                            .lock()
                            .expect("release lock")
                            .recv_timeout(Duration::from_secs(5))
                            .expect("the detached publish is released");
                    }
                }));

                let mut publish = Box::pin(record_latest_guarded_impl(
                    &cache,
                    partition,
                    &address,
                    snapshot,
                    "v2",
                    Some(guard),
                ));
                let mut context = Context::from_waker(Waker::noop());
                assert!(
                    publish.as_mut().poll(&mut context).is_pending(),
                    "the publish must yield while its blocking task is paused"
                );
                paused_rx
                    .recv_timeout(Duration::from_secs(5))
                    .expect("the blocking task reaches the selected phase");
                drop(publish);

                let expected_while_paused = match paused_phase {
                    CompareAndPutPhase::Observed => "v1",
                    CompareAndPutPhase::Published => "v2",
                };
                assert_eq!(
                    row_names(&cache, partition, &address).as_deref(),
                    Some(expected_while_paused),
                    "the seam must expose the selected side of the guarded write"
                );

                release_tx.send(()).expect("release the blocking task");
                for _ in 0..200 {
                    if !body_present(&cache, partition, &address, "v1") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert!(
                    !body_present(&cache, partition, &address, "v1"),
                    "the detached publish task must prune the superseded body before disarming"
                );
                assert_eq!(
                    row_names(&cache, partition, &address).as_deref(),
                    Some("v2"),
                    "the detached task must finish the publish and leave its validator live"
                );
            }
        });
    }

    #[test]
    fn a_clear_cancelled_after_its_tombstone_reclaims_a_republished_body() {
        // Pause after the tombstone commits. The async caller is dropped, then
        // the same validator body is republished before the detached task may
        // continue. Cleanup must still run after that publication; a guard
        // owned by the async frame fires too early and strands the replacement.
        let runtime = tokio::runtime::Runtime::new().expect("runtime builds");
        let (cache, _dir) = open_cache();
        runtime.block_on(async {
            let partition = "p";
            let address = Url::parse("mem:///cancelled-clear").unwrap();
            let generations = Mutex::new(GenerationMap::new());
            let content_key = content_cache_key(partition, &address, "v1");

            let seed = snapshot_avail(&cache, partition, &address).await;
            let _ = record_latest_impl(&cache, partition, &address, seed, "v1").await;
            cache.put(&content_key, b"first body").expect("body stores");

            let key = availability_index_key(partition, &address);
            let seam_key = key.clone();
            let (published_tx, published_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let release_rx = Arc::new(Mutex::new(release_rx));
            cache.set_compare_and_put_seam(Arc::new(move |target, phase| {
                if target == seam_key && phase == CompareAndPutPhase::Published {
                    published_tx
                        .send(())
                        .expect("the test is waiting for the tombstone");
                    release_rx
                        .lock()
                        .expect("release lock")
                        .recv_timeout(Duration::from_secs(5))
                        .expect("the tombstone is released");
                }
            }));

            let mut clear = Box::pin(clear_latest_impl(&cache, partition, &generations, &address));
            let mut context = Context::from_waker(Waker::noop());
            let mut published = false;
            for _ in 0..MAX_POLLS {
                assert!(
                    clear.as_mut().poll(&mut context).is_pending(),
                    "the clear completed before its published seam paused it"
                );
                if published_rx.try_recv().is_ok() {
                    published = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(published, "the tombstone never reached its published seam");
            drop(clear);

            cache.remove_index(&content_key).expect("remove first body");
            cache
                .put(&content_key, b"replacement body")
                .expect("republish the same validator body");
            release_tx.send(()).expect("release the blocking clear");

            for _ in 0..200 {
                if !body_present(&cache, partition, &address, "v1") {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                !body_present(&cache, partition, &address, "v1"),
                "the detached clear must reclaim the body republished before it resumed"
            );
            assert_eq!(
                row_names(&cache, partition, &address),
                None,
                "the tombstone names no validator"
            );
        });
    }

    #[test]
    fn a_clear_exhausting_cas_retries_reclaims_the_row_it_removes() {
        let runtime = tokio::runtime::Runtime::new().expect("runtime builds");
        let dir = tempfile::tempdir().expect("tempdir");
        let config = CacheConfig {
            cache_root: dir.path().join("cache"),
        };
        let cache =
            AvailabilityCache::from_cache(Arc::new(Cache::open(config).expect("cache opens")));
        runtime.block_on(async {
            let partition = "p";
            let address = Url::parse("mem:///contended-clear").unwrap();
            let generations = Mutex::new(GenerationMap::new());
            let key = availability_index_key(partition, &address);

            let seed = snapshot_avail(&cache, partition, &address).await;
            let _ = record_latest_impl(&cache, partition, &address, seed, "v0").await;

            let mut contested_rows = Vec::new();
            for attempt in 0..AVAIL_CAS_ATTEMPTS {
                let validator = format!("raced-{attempt}");
                cache
                    .put(
                        &content_cache_key(partition, &address, &validator),
                        validator.as_bytes(),
                    )
                    .expect("contending body stores");
                let encoded = encode_avail(&validator);
                let entry = cache
                    .put(&format!("seam://availability/{attempt}"), &encoded)
                    .expect("contending availability object stores");
                contested_rows.push((entry.cas_key, encoded.len() as u64));
            }

            let side = Arc::new(Mutex::new(
                rusqlite::Connection::open(
                    ovstorage_cache::CacheConfig::new(dir.path().join("cache"))
                        .state_dir()
                        .join("index.sqlite"),
                )
                .expect("side connection opens"),
            ));
            let attempts = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let seam_attempts = Arc::clone(&attempts);
            let seam_side = Arc::clone(&side);
            let seam_key = key.clone();
            cache.set_compare_and_put_seam(Arc::new(move |target, phase| {
                if target != seam_key || phase != CompareAndPutPhase::Observed {
                    return;
                }
                let attempt = seam_attempts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let (cas_key, size) = &contested_rows[attempt];
                seam_side
                    .lock()
                    .expect("side connection lock")
                    .execute(
                        "UPDATE entries SET cas_key = ?2, size = ?3 \
                         WHERE resolved_target = ?1",
                        rusqlite::params![target, cas_key, size],
                    )
                    .expect("contending row publishes");
            }));

            let removal_key = key.clone();
            let (removed_tx, removed_rx) = mpsc::channel();
            let (release_tx, release_rx) = mpsc::channel();
            let release_rx = Arc::new(Mutex::new(release_rx));
            cache.set_remove_index_returning_seam(Arc::new(move |target| {
                if target == removal_key {
                    removed_tx
                        .send(())
                        .expect("the test is waiting for exact row removal");
                    release_rx
                        .lock()
                        .expect("release lock")
                        .recv_timeout(Duration::from_secs(5))
                        .expect("the detached removal is released");
                }
            }));

            let mut clear = Box::pin(clear_latest_impl(&cache, partition, &generations, &address));
            let mut context = Context::from_waker(Waker::noop());
            let mut removed = false;
            for _ in 0..MAX_POLLS {
                assert!(
                    clear.as_mut().poll(&mut context).is_pending(),
                    "the clear completed before its exact-removal seam paused it"
                );
                if removed_rx.try_recv().is_ok() {
                    removed = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            assert!(removed, "fall-through never removed its exact row");

            assert_eq!(
                attempts.load(std::sync::atomic::Ordering::SeqCst),
                AVAIL_CAS_ATTEMPTS,
                "every bounded CAS attempt must be contested before fall-through"
            );
            let last = format!("raced-{}", AVAIL_CAS_ATTEMPTS - 1);
            assert!(
                cache
                    .get_entry(&availability_index_key(partition, &address))
                    .expect("availability lookup succeeds")
                    .is_none(),
                "fall-through must remove the availability row rather than tombstoning it"
            );
            assert!(
                body_present(&cache, partition, &address, &last),
                "the seam must pause before cleanup derived from the removed row"
            );
            drop(clear);
            release_tx.send(()).expect("release the detached removal");

            for _ in 0..200 {
                if !body_present(&cache, partition, &address, &last) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            assert!(
                !body_present(&cache, partition, &address, &last),
                "cancelling the async clear must not stop its detached task from reclaiming \
                 the body named by the exact row it removed"
            );
        });
    }

    #[test]
    fn a_stale_tee_discards_its_body_before_it_can_yield() {
        // A tee whose generation moved committed a body under a validator the
        // backend no longer holds, so no read will look it up and the write's
        // `MutationGuard` reclaims the validator the write superseded, not this
        // one. The discard is therefore the only thing that can free it, and it
        // has to run before the first await in the branch.
        let runtime = tokio::runtime::Runtime::new().expect("runtime builds");
        let (cache, _dir) = open_cache();
        runtime.block_on(async {
            let partition = "p";
            let address = Url::parse("mem:///stale-tee").unwrap();
            let generations = Mutex::new(GenerationMap::new());

            cache
                .put(&content_cache_key(partition, &address, "v2"), b"tee body")
                .expect("the committed tee body stores");
            let snapshot = snapshot_avail(&cache, partition, &address).await;

            let dropped = dropped_at_an_unprotected_yield(
                finalize_committed_tee_impl(
                    &cache,
                    partition,
                    &generations,
                    &address,
                    TeeCommit {
                        snapshot,
                        etag: "v2",
                        current_generation: 2,
                        start_generation: 1,
                    },
                ),
                || body_present(&cache, partition, &address, "v2"),
            )
            .await;

            assert!(
                !dropped,
                "the finalize yielded with the stale tee's body still indexed, which is \
                 a body nothing can reach"
            );
            assert!(
                !body_present(&cache, partition, &address, "v2"),
                "control: the finalize must have discarded the stale tee's body"
            );
        });
    }
}

#[cfg(test)]
mod ranged_hit_tests {
    use super::*;

    fn range(start: u64, end_inclusive: Option<u64>) -> ByteRange {
        ByteRange {
            start,
            end_inclusive,
        }
    }

    #[test]
    fn cached_range_window_resolves_inclusive_end() {
        assert_eq!(cached_range_window(10, &range(2, Some(5))).unwrap(), (2, 4));
    }

    #[test]
    fn cached_range_window_resolves_open_end() {
        assert_eq!(cached_range_window(10, &range(2, None)).unwrap(), (2, 8));
    }

    #[test]
    fn cached_range_window_accepts_last_byte() {
        assert_eq!(cached_range_window(10, &range(9, Some(9))).unwrap(), (9, 1));
    }

    #[test]
    fn cached_range_window_clamps_end_past_object() {
        assert_eq!(
            cached_range_window(10, &range(2, Some(u64::MAX))).unwrap(),
            (2, 8)
        );
    }

    #[test]
    fn cached_range_window_rejects_start_at_end() {
        assert_eq!(
            cached_range_window(10, &range(10, None))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn cached_range_window_rejects_start_past_end() {
        assert_eq!(
            cached_range_window(10, &range(u64::MAX, None))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn cached_range_window_rejects_empty_object() {
        assert_eq!(
            cached_range_window(0, &range(0, None)).unwrap_err().code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn cached_range_window_rejects_inverted_range() {
        assert_eq!(
            cached_range_window(10, &range(5, Some(4)))
                .unwrap_err()
                .code(),
            ErrorCode::InvalidArgument
        );
    }

    #[test]
    fn cached_range_window_handles_large_offset_without_overflow() {
        assert_eq!(
            cached_range_window(u64::MAX, &range(u64::MAX - 2, Some(u64::MAX))).unwrap(),
            (u64::MAX - 2, 2)
        );
    }

    #[tokio::test]
    async fn read_cached_range_reads_exact_window_with_window_sized_cap() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"0123456789").unwrap();
        let bytes = read_cached_range(file.path(), 10, &range(2, Some(5)), Some(4))
            .await
            .unwrap();
        assert_eq!(bytes, b"2345");
        assert_eq!(bytes.capacity(), 4);
    }

    #[tokio::test]
    async fn read_cached_range_reads_clamped_and_open_ended_windows() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"0123456789").unwrap();
        for end in [None, Some(u64::MAX)] {
            assert_eq!(
                read_cached_range(file.path(), 10, &range(7, end), None)
                    .await
                    .unwrap(),
                b"789"
            );
        }
    }

    #[tokio::test]
    async fn read_cached_range_refuses_over_cap_before_opening_file() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("missing");
        // A nonexistent path distinguishes the pre-read cap check from I/O.
        for cap in [0, 3] {
            let error = read_cached_range(&missing, 10, &range(2, Some(5)), Some(cap))
                .await
                .unwrap_err();
            assert_eq!(error.code(), ErrorCode::ReadCapExceeded);
        }
    }

    #[tokio::test]
    async fn read_cached_range_reports_truncated_blob_as_internal() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), b"012").unwrap();
        let error = read_cached_range(file.path(), 10, &range(2, Some(5)), None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Internal);
    }
}

#[test]
fn the_entry_keys_are_those_of_the_cache_format_contract() {
    let address = Url::parse("https://example.org/A").unwrap();
    assert_eq!(
        content_cache_key("p", &address, "e"),
        "p\u{5}https://example.org/A\0e"
    );
    assert_eq!(
        availability_index_key("p", &address),
        "p\u{6}https://example.org/A"
    );
}
