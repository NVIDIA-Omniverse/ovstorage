// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `RetryWrapper` applies transient-error
//! backoff through the [`WrapperFactory`] trait. It retries single-shot,
//! replayable operations (read/stat/list/delete/copy/...) and does **not** retry
//! the non-replayable streamed writes (`write_stream`) or the multi-round
//! redirect ops. Retried requests carry [`ext::RETRY_OWNED`].
//! A streaming list retries while opening and while obtaining its
//! first item, before anything can have been delivered. Once an item has been
//! returned, stream errors are forwarded without replay. The open and
//! first-item phases each receive the configured `max_attempts` budget, so the
//! worst case is `2 * max_attempts - 1` calls to the inner `list_stream`. See
//! the [module docs](super) for the default-Stack order.

use async_trait::async_trait;
use futures::StreamExt as _;
use ovstorage_retry::{RetryConfig, with_retry_async};
use std::sync::{Arc, RwLock};

use crate::layers::{RETRY_KIND, descriptor};
use crate::*;

use super::config_u64;

/// Read a [`RetryConfig`] from a wrapper's [`LayerConfig`], falling back to
/// the spec defaults for any absent key. The three keys mirror the
/// `RetryConfig` field names (`initial_delay_ms`, `max_delay_ms`,
/// `max_attempts`); each must be a non-negative integer. The result is
/// validated, so a wrapper with `max_attempts = 0` or `initial_delay_ms >
/// max_delay_ms` fails at build time rather than misbehaving at runtime.
fn retry_config_from(config: &LayerConfig) -> Result<RetryConfig> {
    let mut retry = RetryConfig::default();
    if let Some(value) = config.get("initial_delay_ms") {
        retry.initial_delay_ms = config_u64(value, "initial_delay_ms")?;
    }
    if let Some(value) = config.get("max_delay_ms") {
        retry.max_delay_ms = config_u64(value, "max_delay_ms")?;
    }
    if let Some(value) = config.get("max_attempts") {
        retry.max_attempts = config_u32(value, "max_attempts")?;
    }
    retry.validate()?;
    Ok(retry)
}

fn config_u32(value: &ConfigValue, key: &str) -> Result<u32> {
    let n = config_u64(value, key)?;
    u32::try_from(n).map_err(|_| {
        Error::new(
            ErrorCode::InvalidArgument,
            format!("retry config `{key}` exceeds the supported maximum"),
        )
    })
}

fn update_retry_config(retry: &mut RetryConfig, key: &str, value: &ConfigValue) -> Result<()> {
    match key {
        "initial_delay_ms" => retry.initial_delay_ms = config_u64(value, key)?,
        "max_delay_ms" => retry.max_delay_ms = config_u64(value, key)?,
        "max_attempts" => retry.max_attempts = config_u32(value, key)?,
        _ => {
            return Err(Error::new(
                ErrorCode::InvalidArgument,
                format!("unknown retry config key `{key}`"),
            ));
        }
    }
    retry.validate()
}

/// The [`ConfigField`]s for the three keys [`retry_config_from`] reads.
fn retry_config_fields() -> Vec<ConfigField> {
    let defaults = RetryConfig::default();
    vec![
        config_field(
            "initial_delay_ms",
            "Initial delay ms",
            ConfigFieldKind::Integer,
            &format!(
                "Delay before the first retry, in milliseconds; doubles on each later retry \
                 up to `max_delay_ms` (default {})",
                defaults.initial_delay_ms
            ),
        ),
        config_field(
            "max_delay_ms",
            "Max delay ms",
            ConfigFieldKind::Integer,
            &format!(
                "Cap on the delay between retries, in milliseconds (default {})",
                defaults.max_delay_ms
            ),
        ),
        config_field(
            "max_attempts",
            "Max attempts",
            ConfigFieldKind::Integer,
            &format!(
                "Total attempts including the first; must be at least 1 (default {})",
                defaults.max_attempts
            ),
        ),
    ]
}

/// [`WrapperFactory`] for the `retry` wrapper kind ([`RETRY_KIND`]).
pub struct RetryWrapperFactory;

#[async_trait]
impl WrapperFactory for RetryWrapperFactory {
    fn descriptor(&self) -> LayerKindDescriptor {
        let mut descriptor = descriptor(RETRY_KIND, LayerType::Wrapper, false);
        descriptor.config_schema = retry_config_fields();
        descriptor
    }

    async fn create_wrapper(
        &self,
        name: &str,
        config: &LayerConfig,
        inner: LayerHandle,
        _cancel: Option<CancellationToken>,
    ) -> Result<LayerHandle> {
        let retry = retry_config_from(config)?;
        Ok(Arc::new(RetryWrapper {
            name: name.to_string(),
            descriptor: self.descriptor(),
            inner,
            retry: RwLock::new(retry),
        }))
    }
}

/// Retries transient backend failures with exponential backoff. Only the
/// replayable, single-shot operations are retried; streamed writes and the
/// multi-round redirect ops are forwarded unretried.
struct RetryWrapper {
    name: String,
    descriptor: LayerKindDescriptor,
    inner: LayerHandle,
    retry: RwLock<RetryConfig>,
}

impl RetryWrapper {
    fn retry_config(&self) -> RetryConfig {
        *self
            .retry
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// Wrap a single inner-Layer call in the retry loop. Each attempt clones the
/// owned inputs into a fresh `'static` future, so a non-`Clone` request never
/// reaches this macro.
macro_rules! retried {
    ($self:ident, $cancel:ident, $method:ident, $request:expr) => {{
        let mut request = $request;
        request.extensions.insert(ext::RETRY_OWNED, Vec::new());
        let retry = $self.retry_config();
        with_retry_async(&retry, || {
            let inner = Arc::clone(&$self.inner);
            let request = request.clone();
            let cancel = $cancel.clone();
            async move { inner.$method(request, cancel).await }
        })
        .await
    }};
}

#[async_trait]
impl Layer for RetryWrapper {
    fn name(&self) -> &str {
        &self.name
    }

    fn descriptor(&self) -> LayerKindDescriptor {
        self.descriptor.clone()
    }

    /// Pass-through slots delegate to `inner` via the trait defaults — that
    /// includes the deliberately unretried, non-replayable operations
    /// (`write_stream` and the multi-round redirect ops).
    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    fn root_info_for_cached(&self, url: &Url, cx: &Extensions) -> Option<Result<RootInfo>> {
        self.inner_layer()?.root_info_for_cached(url, cx)
    }

    fn supports_buffered_write_capture(&self) -> bool {
        self.inner.supports_buffered_write_capture()
    }

    async fn update_layer_config(
        &self,
        request: Request<LayerConfigUpdateRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        if request.input.target != self.name {
            return self.inner.update_layer_config(request, cancel).await;
        }
        bail_if_cancelled(&cancel)?;
        let mut retry = self
            .retry
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut updated = *retry;
        update_retry_config(&mut updated, &request.input.key, &request.input.value)?;
        *retry = updated;
        Ok(())
    }

    // --- retried operations -------------------------------------------------

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        retried!(self, cancel, stat, request)
    }

    async fn read(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        retried!(self, cancel, read, request)
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteResult> {
        // Only buffered (`Body::Bytes`) writes are replayable. `Body::LocalFile`
        // and `Body::Stream` pass through on a single attempt.
        let Request {
            mut extensions,
            input,
        } = request;
        let WriteRequest {
            address,
            body,
            options,
        } = input;
        match body {
            Body::Bytes(bytes) => {
                extensions.insert(ext::RETRY_OWNED, Vec::new());
                let retry = self.retry_config();
                with_retry_async(&retry, || {
                    let inner = Arc::clone(&self.inner);
                    let cancel = cancel.clone();
                    let request = Request {
                        extensions: extensions.clone(),
                        input: WriteRequest {
                            address: address.clone(),
                            body: Body::Bytes(bytes.clone()),
                            options: options.clone(),
                        },
                    };
                    async move { inner.write(request, cancel).await }
                })
                .await
            }
            body => {
                self.inner
                    .write(
                        Request {
                            extensions,
                            input: WriteRequest {
                                address,
                                body,
                                options,
                            },
                        },
                        cancel,
                    )
                    .await
            }
        }
    }

    async fn delete(
        &self,
        request: Request<DeleteRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        retried!(self, cancel, delete, request)
    }

    async fn copy(
        &self,
        request: Request<CopyRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<WriteStep> {
        retried!(self, cancel, copy, request)
    }

    async fn rename(
        &self,
        request: Request<RenameRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        retried!(self, cancel, rename, request)
    }

    async fn update_metadata(
        &self,
        request: Request<UpdateMetadataRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        retried!(self, cancel, update_metadata, request)
    }

    async fn check_access(
        &self,
        request: Request<CheckAccessRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<AccessDecision> {
        retried!(self, cancel, check_access, request)
    }

    async fn materialize(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<LocalDelegate> {
        retried!(self, cancel, materialize, request)
    }

    /// Retry the stream open eagerly, then retry a lazy first-poll failure when
    /// the caller first requests an item. No item has been exposed at that
    /// point, so reopening cannot duplicate output. After the first successful
    /// item, the remainder is forwarded unchanged and never reopens.
    ///
    /// Opening and first-item establishment use independent `max_attempts`
    /// budgets. The already-open stream is the first attempt of the second
    /// phase, bounding total inner opens at `2 * max_attempts - 1`.
    async fn list_stream(
        &self,
        mut request: Request<ListRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        request.extensions.insert(ext::RETRY_OWNED, Vec::new());
        let initial_stream = retried!(self, cancel, list_stream, request.clone())?;
        let inner = Arc::clone(&self.inner);
        Ok(retried_entry_stream(
            self.retry_config(),
            initial_stream,
            move || {
                let inner = Arc::clone(&inner);
                let request = request.clone();
                let cancel = cancel.clone();
                Box::pin(async move { inner.list_stream(request, cancel).await })
            },
        ))
    }

    /// Same two-phase retry as [`Layer::list_stream`], for version history.
    async fn list_versions(
        &self,
        mut request: Request<ListVersionsRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ListStream> {
        request.extensions.insert(ext::RETRY_OWNED, Vec::new());
        let initial_stream = retried!(self, cancel, list_versions, request.clone())?;
        let inner = Arc::clone(&self.inner);
        Ok(retried_entry_stream(
            self.retry_config(),
            initial_stream,
            move || {
                let inner = Arc::clone(&inner);
                let request = request.clone();
                let cancel = cancel.clone();
                Box::pin(async move { inner.list_versions(request, cancel).await })
            },
        ))
    }

    async fn get_latest_version(
        &self,
        request: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ObjectInfo> {
        retried!(self, cancel, get_latest_version, request)
    }

    async fn watch_directory(
        &self,
        request: Request<WatchDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ChangeStream> {
        // Retry only the open; return the inner ChangeStream unchanged so its
        // Pull or Push delivery form is preserved.
        retried!(self, cancel, watch_directory, request)
    }

    async fn create_directory(
        &self,
        request: Request<CreateDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<BackendItemInfo> {
        retried!(self, cancel, create_directory, request)
    }

    async fn delete_directory(
        &self,
        request: Request<DeleteDirectoryRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<()> {
        retried!(self, cancel, delete_directory, request)
    }
}

/// Wrap an already-open entry stream so that a failure before its first item
/// reopens through `reopen` under `retry`, while anything after the first
/// successful item is forwarded unchanged.
///
/// `once` does not run the establishment future until the consumer polls the
/// returned stream, preserving the pull-demand boundary. The first attempt
/// consumes `initial_stream`; later attempts call `reopen`. Once an item
/// succeeds, `chain` restores it ahead of the untouched remainder.
fn retried_entry_stream<Reopen>(
    retry: RetryConfig,
    initial_stream: ListStream,
    reopen: Reopen,
) -> ListStream
where
    Reopen: Fn() -> futures::future::BoxFuture<'static, Result<ListStream>> + Send + Sync + 'static,
{
    let stream = futures::stream::once(async move {
        let mut initial_stream = Some(initial_stream);
        match with_retry_async(&retry, || {
            let initial_stream = initial_stream.take();
            let reopen = &reopen;
            async move {
                let mut stream = match initial_stream {
                    Some(stream) => stream,
                    None => reopen().await?,
                };
                match stream.next().await {
                    Some(Ok(first)) => Ok(Box::pin(
                        futures::stream::once(async move { Ok(first) }).chain(stream),
                    ) as ListStream),
                    Some(Err(error)) => Err(error),
                    None => Ok(Box::pin(futures::stream::empty()) as ListStream),
                }
            }
        })
        .await
        {
            Ok(stream) => stream,
            Err(error) => Box::pin(futures::stream::once(async move { Err(error) })) as ListStream,
        }
    })
    .flatten();
    Box::pin(stream)
}

#[cfg(test)]
mod list_stream_tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use futures::StreamExt as _;
    use parking_lot::Mutex;

    use super::*;

    struct ListingLayer {
        items: Vec<ObjectInfo>,
        retry_riders: Mutex<Vec<Option<Vec<u8>>>>,
        stream_opens: AtomicUsize,
        stream_polls: Arc<AtomicUsize>,
        fail_first_open: bool,
        fail_first_poll: bool,
        fail_first_poll_nonretryable: bool,
        fail_mid_stream: bool,
    }

    impl ListingLayer {
        fn new(items: Vec<ObjectInfo>) -> Self {
            Self {
                items,
                retry_riders: Mutex::default(),
                stream_opens: AtomicUsize::new(0),
                stream_polls: Arc::new(AtomicUsize::new(0)),
                fail_first_open: false,
                fail_first_poll: false,
                fail_first_poll_nonretryable: false,
                fail_mid_stream: false,
            }
        }

        fn record_rider(&self, mut extensions: Extensions) {
            self.retry_riders
                .lock()
                .push(extensions.remove(ext::RETRY_OWNED));
        }
    }

    #[async_trait]
    impl Layer for ListingLayer {
        fn name(&self) -> &str {
            "listing"
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            descriptor("listing", LayerType::Backend, false)
        }

        async fn stat(
            &self,
            request: Request<StatRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            self.record_rider(request.extensions);
            Err(Error::new(ErrorCode::Transient, "stat failed"))
        }

        async fn write_stream(
            &self,
            request: Request<WriteRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<WriteResult> {
            self.record_rider(request.extensions);
            Err(Error::new(ErrorCode::Transient, "write stream failed"))
        }

        async fn list_stream(
            &self,
            request: Request<ListRequest>,
            _cancel: Option<CancellationToken>,
        ) -> Result<ListStream> {
            self.record_rider(request.extensions);
            let open = self.stream_opens.fetch_add(1, Ordering::SeqCst);
            if self.fail_first_open && open == 0 {
                return Err(Error::new(ErrorCode::Transient, "open failed"));
            }
            let mut entries = self.items.iter().cloned().map(Ok).collect::<Vec<_>>();
            if self.fail_first_poll && open == 0 {
                entries.insert(
                    0,
                    Err(Error::new(ErrorCode::Transient, "first poll failed")),
                );
            }
            if self.fail_first_poll_nonretryable && open == 0 {
                entries.insert(
                    0,
                    Err(Error::new(ErrorCode::PermissionDenied, "access denied")),
                );
            }
            if self.fail_mid_stream {
                entries.push(Err(Error::new(ErrorCode::Transient, "mid-stream failed")));
            }
            let mut entries = entries.into_iter();
            let stream_polls = Arc::clone(&self.stream_polls);
            Ok(Box::pin(futures::stream::poll_fn(move |_| {
                stream_polls.fetch_add(1, Ordering::SeqCst);
                std::task::Poll::Ready(entries.next())
            })))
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
            prefix: Url::parse("test://host/root/").unwrap(),
            options,
        })
    }

    fn wrapper(inner: LayerHandle) -> RetryWrapper {
        RetryWrapper {
            name: "retry".to_string(),
            descriptor: RetryWrapperFactory.descriptor(),
            inner,
            retry: RwLock::new(RetryConfig {
                initial_delay_ms: 0,
                max_delay_ms: 0,
                max_attempts: 3,
            }),
        }
    }

    #[tokio::test]
    async fn stat_carries_the_retry_rider_on_every_attempt() {
        let inner = Arc::new(ListingLayer::new(Vec::new()));
        let request = Request::new(StatRequest {
            address: Url::parse("test://host/root/a").unwrap(),
            options: StatOptions::default(),
        });

        let error = wrapper(inner.clone())
            .stat(request, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(*inner.retry_riders.lock(), vec![Some(Vec::new()); 3]);
    }

    #[tokio::test]
    async fn write_stream_passes_through_without_the_retry_rider() {
        let inner = Arc::new(ListingLayer::new(Vec::new()));
        let request = Request::new(WriteRequest {
            address: Url::parse("test://host/root/a").unwrap(),
            body: Body::Stream(BodyStream::from_iter(std::iter::empty())),
            options: WriteOptions::default(),
        });

        let error = wrapper(inner.clone())
            .write_stream(request, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(*inner.retry_riders.lock(), [None]);
    }

    #[tokio::test]
    async fn streaming_forwards_every_entry() {
        let expected = vec![item("test://host/root/a"), item("test://host/root/b")];
        let retry = wrapper(Arc::new(ListingLayer::new(expected.clone())));

        let streamed = retry
            .list_stream(request(ListOptions::default()), None)
            .await
            .unwrap()
            .collect::<Vec<_>>()
            .await
            .into_iter()
            .collect::<Result<Vec<_>>>()
            .unwrap();

        assert_eq!(streamed, expected);
    }

    #[tokio::test]
    async fn retries_open_but_never_retries_a_mid_stream_error() {
        let inner = Arc::new(ListingLayer {
            fail_first_open: true,
            fail_mid_stream: true,
            ..ListingLayer::new(vec![item("test://host/root/a")])
        });
        let retry = wrapper(inner.clone());

        let mut stream = retry
            .list_stream(request(ListOptions::default()), None)
            .await
            .expect("the transient open is retried");
        assert_eq!(inner.stream_opens.load(Ordering::SeqCst), 2);
        assert_eq!(stream.next().await.unwrap().unwrap(), inner.items[0]);

        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::Transient);
        assert_eq!(error.message(), "mid-stream failed");
        assert!(stream.next().await.is_none());
        assert_eq!(
            inner.stream_opens.load(Ordering::SeqCst),
            2,
            "polling a returned stream must never enter the open retry loop",
        );
    }

    #[tokio::test]
    async fn retries_a_lazy_first_poll_failure_before_delivery() {
        let inner = Arc::new(ListingLayer {
            fail_first_poll: true,
            ..ListingLayer::new(vec![item("test://host/root/a")])
        });
        let retry = wrapper(inner.clone());

        let mut stream = retry
            .list_stream(request(ListOptions::default()), None)
            .await
            .expect("opening the lazy stream succeeds");

        assert_eq!(
            inner.stream_polls.load(Ordering::SeqCst),
            0,
            "opening list_stream must not pull its first item",
        );
        assert_eq!(stream.next().await.unwrap().unwrap(), inner.items[0]);
        assert!(stream.next().await.is_none());

        assert_eq!(inner.stream_opens.load(Ordering::SeqCst), 2);
        assert_eq!(inner.stream_polls.load(Ordering::SeqCst), 3);
        assert_eq!(*inner.retry_riders.lock(), vec![Some(Vec::new()); 2]);
    }

    #[tokio::test]
    async fn forwards_a_nonretryable_first_poll_failure_without_reopening() {
        let inner = Arc::new(ListingLayer {
            fail_first_poll_nonretryable: true,
            ..ListingLayer::new(vec![item("test://host/root/a")])
        });
        let retry = wrapper(inner.clone());

        let mut stream = retry
            .list_stream(request(ListOptions::default()), None)
            .await
            .expect("opening the lazy stream succeeds");

        let error = stream.next().await.unwrap().unwrap_err();
        assert_eq!(error.code(), ErrorCode::PermissionDenied);
        assert_eq!(error.message(), "access denied");
        assert!(stream.next().await.is_none());
        assert_eq!(inner.stream_opens.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn opening_does_not_poll_the_inner_stream() {
        let inner = Arc::new(ListingLayer::new(vec![item("test://host/root/a")]));
        let retry = wrapper(inner.clone());

        let mut stream = retry
            .list_stream(request(ListOptions::default()), None)
            .await
            .expect("opening the lazy stream succeeds");

        assert_eq!(inner.stream_opens.load(Ordering::SeqCst), 1);
        assert_eq!(inner.stream_polls.load(Ordering::SeqCst), 0);
        assert_eq!(stream.next().await.unwrap().unwrap(), inner.items[0]);
        assert_eq!(inner.stream_polls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn empty_inner_stream_terminates_without_repolling() {
        let inner = Arc::new(ListingLayer::new(Vec::new()));
        let retry = wrapper(inner.clone());

        let mut stream = retry
            .list_stream(request(ListOptions::default()), None)
            .await
            .expect("opening the empty stream succeeds");

        assert!(stream.next().await.is_none());
        assert_eq!(inner.stream_opens.load(Ordering::SeqCst), 1);
        assert_eq!(
            inner.stream_polls.load(Ordering::SeqCst),
            1,
            "the adapter must replace an exhausted inner stream with a fresh terminator",
        );
        assert!(stream.next().await.is_none());
        assert_eq!(inner.stream_polls.load(Ordering::SeqCst), 1);
    }
}
