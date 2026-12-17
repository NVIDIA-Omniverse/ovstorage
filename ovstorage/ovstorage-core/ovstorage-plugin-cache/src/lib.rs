// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![doc = include_str!("../README.md")]

use ovstorage_plugin::*;

mod byte_cache;
mod size_budget;
pub use size_budget::{DEFAULT_BYTE_CACHE_MAX_BYTES, byte_cache_size_options};
mod metadata_cache;
mod notification_drain;
mod route_validators;

#[cfg(feature = "test-seams")]
pub use notification_drain::{
    WatchDrainPhase, WatchDrainSeam, clear_watch_drain_seam, set_watch_drain_seam,
};

pub use byte_cache::{ByteCacheGenerations, ByteCacheWrapperFactory};
pub use metadata_cache::MetadataCacheWrapperFactory;

pub const BYTE_CACHE_KIND: &str = "byte_cache";
pub const METADATA_CACHE_KIND: &str = "metadata_cache";

pub(crate) const READ_TO_BYTES_EXTENSION: &str = "ovstorage.read_to_bytes";

pub(crate) mod ext {
    pub(crate) use ovstorage_layer::ext::{FRESH_STAT, PRINCIPAL_ID, RESOLVED_OAUTH_CREDENTIAL};
}

pub(crate) mod layers {
    pub(crate) use crate::{BYTE_CACHE_KIND, METADATA_CACHE_KIND, descriptor};
}

pub(crate) mod routing {
    use ovstorage_plugin::{ListOptions, Url, address};

    /// Whether a listing under `options` has the one shape a cached listing
    /// may take: the whole first level. The cache keys listing and per-file
    /// rows by the listing's `versioned_address`. These rows can answer a stat
    /// with the same flag when the route's `list_entry_fields` cover its request.
    pub(crate) fn list_options_are_cacheable_for_stat(options: &ListOptions) -> bool {
        !options.recursive
    }

    /// Whether a `stat` of `address` produces a cache entry. Directory-form
    /// stats never do. The cache keys a stat row by `versioned_address`. A
    /// direct-stat row holds the fields its upstream response resolved.
    ///
    /// One definition, because two layers read it: the metadata cache decides
    /// what to store with it, and the byte cache decides with it whether a
    /// forwarded read is worth a watch scope. A scope registered for a read
    /// that stores nothing spends a candidate slot on nothing.
    pub(crate) fn stat_is_cacheable(address: &Url) -> bool {
        !address::is_directory(address)
    }

    /// Whether a `list` of `prefix` under `options` produces a cache entry.
    /// See [`stat_is_cacheable`] for why this is shared.
    pub(crate) fn list_is_cacheable(prefix: &Url, options: &ListOptions) -> bool {
        list_options_are_cacheable_for_stat(options)
            && prefix.query().is_none()
            && prefix.fragment().is_none()
    }
}

pub(crate) mod listing {
    use std::pin::Pin;
    use std::task::{Context, Poll};

    use futures::Stream;
    use ovstorage_plugin::{ListStream, ObjectInfo, Result};

    /// A listing stream that reports its own completion.
    ///
    /// Every entry is forwarded as the consumer pulls it, so the wrapper adds
    /// no prefetch and no buffering beyond what `on_complete` chooses to keep.
    /// `on_complete` runs exactly once, only when the inner stream ends
    /// naturally: a stream that yields an error or is dropped part-way never
    /// completes, which is what lets a cache treat the completed listing as
    /// authoritative for its directory.
    pub(crate) struct CompletionListStream<F: FnOnce(Vec<ObjectInfo>) + Send + Unpin> {
        inner: Option<ListStream>,
        /// Entries seen so far, while `retain` permits. A zero limit retains no
        /// entries but preserves completion. `None` once a nonzero limit is
        /// exceeded, so an oversized directory costs no memory beyond entries
        /// in flight.
        seen: Option<Vec<ObjectInfo>>,
        retain_at_most: usize,
        on_complete: Option<F>,
    }

    impl<F: FnOnce(Vec<ObjectInfo>) + Send + Unpin> CompletionListStream<F> {
        pub(crate) fn new(inner: ListStream, retain_at_most: usize, on_complete: F) -> Self {
            Self {
                inner: Some(inner),
                seen: Some(Vec::new()),
                retain_at_most,
                on_complete: Some(on_complete),
            }
        }
    }

    impl<F: FnOnce(Vec<ObjectInfo>) + Send + Unpin> Stream for CompletionListStream<F> {
        type Item = Result<ObjectInfo>;

        fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
            let this = self.get_mut();
            let Some(inner) = this.inner.as_mut() else {
                return Poll::Ready(None);
            };
            match inner.as_mut().poll_next(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Some(Ok(item))) => {
                    if let Some(seen) = this.seen.as_mut() {
                        if seen.len() < this.retain_at_most {
                            seen.push(item.clone());
                        } else if this.retain_at_most != 0 {
                            this.seen = None;
                        }
                    }
                    Poll::Ready(Some(Ok(item)))
                }
                Poll::Ready(Some(Err(error))) => {
                    this.inner = None;
                    this.seen = None;
                    this.on_complete = None;
                    Poll::Ready(Some(Err(error)))
                }
                Poll::Ready(None) => {
                    this.inner = None;
                    if let (Some(seen), Some(on_complete)) =
                        (this.seen.take(), this.on_complete.take())
                    {
                        on_complete(seen);
                    }
                    Poll::Ready(None)
                }
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        use futures::StreamExt as _;
        use ovstorage_plugin::{BackendItemInfo, ObjectKind, Url};

        use super::*;

        #[tokio::test]
        async fn zero_retention_reports_nonempty_completion() {
            let item = ObjectInfo::from((
                Url::parse("test:///root/item").unwrap(),
                BackendItemInfo {
                    kind: ObjectKind::File,
                    ..BackendItemInfo::default()
                },
            ));
            let inner: ListStream = Box::pin(futures::stream::iter([Ok(item.clone())]));
            let completed = Arc::new(AtomicBool::new(false));
            let completed_on_end = Arc::clone(&completed);
            let mut stream = CompletionListStream::new(inner, 0, move |seen| {
                assert!(seen.is_empty());
                completed_on_end.store(true, Ordering::SeqCst);
            });

            assert_eq!(stream.next().await.unwrap().unwrap(), item);
            assert!(!completed.load(Ordering::SeqCst));
            assert!(stream.next().await.is_none());
            assert!(completed.load(Ordering::SeqCst));
        }
    }
}

pub(crate) mod read_helpers {
    pub(crate) use ovstorage_layer::read_bytes_max_bytes_error;
}

pub(crate) fn descriptor(
    kind: impl Into<String>,
    layer_type: LayerType,
    accepts_connections: bool,
) -> LayerKindDescriptor {
    let kind = kind.into();
    LayerKindDescriptor {
        display_name: kind.clone(),
        kind,
        layer_type,
        description: None,
        config_schema: Vec::new(),
        credential_schema: Vec::new(),
        credential_methods: Vec::new(),
        icon: None,
        accepts_connections,
        auth_capable: false,
        // The layers this crate registers own no storage, so none of them can
        // carry a write's `user_metadata`.
        supports_user_metadata: false,
    }
}

pub(crate) fn config_u64(value: &ConfigValue, key: &str) -> Result<u64> {
    match value {
        ConfigValue::Int(value) if *value >= 0 => Ok(*value as u64),
        _ => Err(Error::new(
            ErrorCode::InvalidArgument,
            format!("layer config `{key}` must be a non-negative integer"),
        )),
    }
}

pub(crate) fn cache_config_field(
    key: &str,
    display_name: &str,
    kind: ConfigFieldKind,
    required: bool,
    help: &str,
) -> ConfigField {
    ConfigField {
        key: key.to_string(),
        display_name: display_name.to_string(),
        kind,
        required,
        default: None,
        help: Some(help.to_string()),
        example: None,
        group: None,
        advanced: false,
    }
}

pub(crate) async fn buffer_read_stream(
    mut stream: ReadStream,
    max_bytes: Option<u64>,
) -> Result<Vec<u8>> {
    use futures::StreamExt as _;

    let mut bytes = Vec::new();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        if let Some(cap) = max_bytes
            && (bytes.len() as u64).saturating_add(chunk.len() as u64) > cap
        {
            return Err(read_helpers::read_bytes_max_bytes_error(cap));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}
