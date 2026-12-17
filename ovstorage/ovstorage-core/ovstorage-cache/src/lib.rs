// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

mod app_record;
pub use app_record::ApplicationIdentity;
#[cfg(all(unix, any(test, feature = "test-seams")))]
#[doc(hidden)]
pub use app_record::replace_app_record_once;
mod byte;
mod format_dir;
mod format_records;
mod record_file;
pub use format_dir::{FORMAT_DIR, FormatName, parse_format_name, refuse_format_named_root};
pub use format_records::BudgetState;
pub mod errors;
pub mod fs_probe;
mod fs_retry;
mod lease;
mod use_lock;
#[cfg(any(test, feature = "test-seams"))]
#[doc(hidden)]
pub use use_lock::{UseLockWaitGuard, shorten_use_lock_wait};
pub mod metadata;
mod migrations;
pub mod observer;

pub use errors::map_sql;

pub use byte::{
    ALLOW_NETWORK_FILESYSTEM_KEY, ByteCache, ByteCacheEntry, ByteCacheLookup, ByteCacheObject,
    ByteCachePut, ByteCacheStatus, Cache, CacheConfig, CacheEntry, CacheLookup, CacheOptions,
    CachePut, CacheStatus, CachedObject, EntryEtag, EntryValidator, RecoveryOutcome, StreamingPut,
    WHEN_UNUSABLE_KEY, WhenUnusable, state_root_refusal,
};
#[cfg(any(test, feature = "test-seams"))]
pub use byte::{
    CompareAndPutFault, CompareAndPutFaultPoint, CompareAndPutPhase, CompareAndPutSeam,
    CompareAndRemoveSeam, PublishCommitSeam, RemoveIndexReturningSeam,
};
pub use fs_probe::{FsKind, fs_kind};
#[cfg(any(test, feature = "test-seams"))]
#[doc(hidden)]
pub use fs_probe::{NetworkFilesystemGuard, treat_as_network_filesystem};
pub use lease::{CacheProcess, Lease};
pub use metadata::{
    CostFlags, DisabledDispatcher, FencedInsert, FencedPageInsert, Invalidation, MetadataCache,
    MetadataCacheConfig, MetadataCacheKey, MetadataCachePayload, MetadataKind, MetadataLookup,
    NotificationDispatcher, ProducingRoot,
};
pub use migrations::CURRENT_SCHEMA_VERSION;
pub use observer::{
    EvictionReason, FillOutcome, LookupOutcome, MetricsObserver, NoopObserver, Observer,
};
