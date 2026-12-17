// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Caller-visible identity contracts. Providers supply objects, not assertions.

use std::collections::BTreeMap;

use async_trait::async_trait;
use futures::StreamExt;
use ovstorage_plugin::*;

use crate::{Scenario, ScenarioReport};

/// Seed or replace a fixture object. Writable providers use the Layer write;
/// for a read-only route the origin changes independently of the reader.
#[async_trait]
pub trait IdentitySeed: Sync {
    /// A wire-level conditional GET can refuse without returning current metadata.
    fn refusal_can_omit_etag(&self) -> bool {
        false
    }

    async fn put(
        &self,
        layer: &dyn Layer,
        address: &Url,
        bytes: &[u8],
    ) -> Result<Option<ObjectInfo>> {
        let result = layer
            .write(
                Request::new(WriteRequest {
                    address: address.clone(),
                    body: Body::Bytes(bytes.to_vec()),
                    options: Default::default(),
                }),
                None,
            )
            .await?;
        Ok(Some(result.info))
    }
}

impl IdentitySeed for () {}

/// A writable fixture whose origin does not include the live validator in a refusal.
pub struct BlindRefusal;
impl IdentitySeed for BlindRefusal {
    fn refusal_can_omit_etag(&self) -> bool {
        true
    }
}

const FIRST: &[u8] = b"first";
const NEXT: &[u8] = b"other";

type Check = std::result::Result<Option<String>, String>;
fn explain(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn report(s: &Scenario, result: Check) -> ScenarioReport {
    match result {
        Ok(None) => ScenarioReport::passed(s, vec![]),
        Ok(Some(reason)) => ScenarioReport::skipped(s, reason),
        Err(reason) => ScenarioReport::failed(s, reason, vec![]),
    }
}

async fn stat(layer: &dyn Layer, addr: &Url) -> Result<ObjectInfo> {
    layer
        .stat(
            Request::new(StatRequest {
                address: addr.clone(),
                options: StatOptions {
                    fields: InfoFields::ETAG,
                    ..Default::default()
                },
            }),
            None,
        )
        .await
}

/// Read selection for an identity probe. Both forms return the complete fixture
/// payload, so even a buffered range can be compared against writes and stats.
#[derive(Clone, Copy, Debug)]
pub enum IdentityRead {
    Whole,
    ClosedRange,
}

impl IdentityRead {
    fn options(self, bytes: &[u8]) -> ReadOptions {
        ReadOptions {
            range: match self {
                IdentityRead::Whole => None,
                IdentityRead::ClosedRange => Some(ByteRange {
                    start: 0,
                    end_inclusive: Some(bytes.len() as u64 - 1),
                }),
            },
            ..Default::default()
        }
    }

    async fn check_bytes(
        self,
        layer: &dyn Layer,
        addr: &Url,
        pin: Option<&str>,
        expected: &[u8],
    ) -> std::result::Result<ObjectInfo, String> {
        let result = read(layer, addr, pin, self.options(expected))
            .await
            .map_err(explain)?;
        contents(result, expected).await
    }
}

async fn read(
    layer: &dyn Layer,
    addr: &Url,
    pin: Option<&str>,
    options: ReadOptions,
) -> Result<ReadResult> {
    layer
        .read(
            Request::new(ReadRequest {
                address: addr.clone(),
                options: ReadOptions {
                    if_match: pin.map(str::to_owned),
                    ..options
                },
            }),
            None,
        )
        .await
}

async fn collect(read: ReadResult) -> std::result::Result<(Vec<u8>, ObjectInfo), String> {
    match read {
        ReadResult::Redirect(_) => Err("redirect reached caller without a follower".into()),
        ReadResult::LocalDelegate(local) => Ok((
            tokio::fs::read(&local.path).await.map_err(explain)?,
            local.info,
        )),
        ReadResult::Bytes { bytes, info } => Ok((bytes, info)),
        ReadResult::Stream { mut stream, info } => {
            let mut bytes = Vec::new();
            while let Some(chunk) = stream.next().await {
                bytes.extend_from_slice(&chunk.map_err(explain)?);
            }
            Ok((bytes, info))
        }
    }
}

async fn contents(read: ReadResult, expected: &[u8]) -> std::result::Result<ObjectInfo, String> {
    let (bytes, info) = collect(read).await?;
    if bytes != expected {
        return Err(format!("read returned {bytes:?}, expected {expected:?}"));
    }
    Ok(info)
}

impl Scenario {
    /// Check both current and stale pins, including data with no validator.
    pub async fn drive_pinned_read(
        &self,
        layer: &dyn Layer,
        addr: &Url,
        seed: &dyn IdentitySeed,
        mode: IdentityRead,
    ) -> ScenarioReport {
        report(self, pinned_read(layer, addr, seed, mode).await)
    }

    /// The fixture seeds a cold object *below* the cache. `fill_reason`
    /// observes the cache diagnostic from the first read, before the second.
    pub async fn drive_cache_outcome(
        &self,
        cached: &dyn Layer,
        addr: &Url,
        reads: impl Fn() -> usize,
        served_in_place: impl FnOnce() -> bool,
        fill_reason: impl FnOnce() -> Option<String>,
    ) -> ScenarioReport {
        report(
            self,
            cache_outcome(cached, addr, reads, served_in_place, fill_reason).await,
        )
    }

    /// Exercise content replacement and the other content mutations this
    /// root advertises. Reuse destination addresses with different content.
    pub async fn drive_strong_etag(
        &self,
        layer: &dyn Layer,
        addr: &Url,
        seed: &dyn IdentitySeed,
        mode: IdentityRead,
    ) -> ScenarioReport {
        report(
            self,
            async {
                let caps = layer
                    .root_info_for(addr, &Extensions::new(), None)
                    .await
                    .map_err(explain)?
                    .capabilities;
                let mut history = History {
                    mode,
                    seen: BTreeMap::new(),
                };
                for bytes in [FIRST, NEXT] {
                    history.put(layer, addr, bytes, seed).await?;
                }
                let other = addr.join("identity-sibling").map_err(explain)?;
                let mut copy_gap = false;
                if caps.supports_copy {
                    history.put(layer, &other, FIRST, seed).await?;
                    let copy = layer
                        .copy(
                            Request::new(CopyRequest {
                                source: addr.clone(),
                                destination: other.clone(),
                                options: Default::default(),
                            }),
                            None,
                        )
                        .await;
                    match copy {
                        Ok(WriteStep::Done(result)) => {
                            history.record(&other, &result.info, NEXT)?;
                            history.observe(layer, &other, NEXT).await?;
                        }
                        Ok(_) => return Err("unresolved copy redirect".into()),
                        Err(error) if error.code() == ErrorCode::Unsupported => copy_gap = true,
                        Err(error) => return Err(explain(error)),
                    }
                }
                if caps.supports_rename {
                    history.put(layer, &other, FIRST, seed).await?;
                    layer
                        .rename(
                            Request::new(RenameRequest {
                                source: other.clone(),
                                destination: addr.clone(),
                                options: Default::default(),
                            }),
                            None,
                        )
                        .await
                        .map_err(explain)?;
                    history.observe(layer, addr, FIRST).await?;
                }
                if caps.supports_delete {
                    layer
                        .delete(
                            Request::new(DeleteRequest {
                                address: addr.clone(),
                                options: Default::default(),
                            }),
                            None,
                        )
                        .await
                        .map_err(explain)?;
                    history.put(layer, addr, b"third", seed).await?;
                }
                Ok(if history.seen.is_empty() {
                    Some("no Strong etag reported".into())
                } else if copy_gap {
                    Some("copy unsupported for fixture object".into())
                } else {
                    None
                })
            }
            .await,
        )
    }
}

struct History {
    mode: IdentityRead,
    seen: BTreeMap<(Url, String), Vec<u8>>,
}
impl History {
    fn record(
        &mut self,
        addr: &Url,
        info: &ObjectInfo,
        bytes: &[u8],
    ) -> std::result::Result<(), String> {
        if info.etag_strength == EtagStrength::Strong
            && let Some(tag) = &info.etag
            && let Some(old) = self
                .seen
                .insert((addr.clone(), tag.clone()), bytes.to_vec())
            && old != bytes
        {
            return Err(format!(
                "Strong etag {tag:?} at {addr} identifies different bytes"
            ));
        }
        Ok(())
    }
    async fn observe(
        &mut self,
        layer: &dyn Layer,
        addr: &Url,
        bytes: &[u8],
    ) -> std::result::Result<(), String> {
        self.record(addr, &stat(layer, addr).await.map_err(explain)?, bytes)?;
        self.record(
            addr,
            &self.mode.check_bytes(layer, addr, None, bytes).await?,
            bytes,
        )
    }
    async fn put(
        &mut self,
        layer: &dyn Layer,
        addr: &Url,
        bytes: &[u8],
        seed: &dyn IdentitySeed,
    ) -> std::result::Result<(), String> {
        if let Some(info) = seed.put(layer, addr, bytes).await.map_err(explain)? {
            self.record(addr, &info, bytes)?;
        }
        self.observe(layer, addr, bytes).await
    }
}

async fn pinned_read(
    layer: &dyn Layer,
    addr: &Url,
    seed: &dyn IdentitySeed,
    mode: IdentityRead,
) -> Check {
    seed.put(layer, addr, FIRST).await.map_err(explain)?;
    let before = stat(layer, addr).await.map_err(explain)?;
    let unpinned = mode.check_bytes(layer, addr, None, FIRST).await?;
    let pin = before
        .etag
        .as_deref()
        .or(unpinned.etag.as_deref())
        .unwrap_or("unobserved-validator");
    if let Some(matching) = before.etag.as_deref().or(unpinned.etag.as_deref()) {
        let matched = mode.check_bytes(layer, addr, Some(matching), FIRST).await?;
        let disagrees_with_stat = before.etag.is_some()
            && matched.etag.is_some()
            && (matched.etag != before.etag || matched.etag_strength != before.etag_strength);
        if matched.etag != unpinned.etag
            || matched.etag_strength != unpinned.etag_strength
            || disagrees_with_stat
        {
            return Err(
                "matching pin returned different identity than unpinned read or stat".into(),
            );
        }
    } else {
        let matched = mode.check_bytes(layer, addr, Some(pin), FIRST).await?;
        if matched.etag.is_some() {
            return Err("only the pinned read returned a validator".into());
        }
    }
    seed.put(layer, addr, NEXT).await.map_err(explain)?;
    let after = stat(layer, addr).await.map_err(explain)?;
    let current = mode.check_bytes(layer, addr, None, NEXT).await?;
    // With coarse validators a same-length replacement can retain its
    // etag. Exercise a definitely stale pin even in that case.
    if after.etag.is_some() && current.etag.is_some() && after.etag != current.etag {
        return Err("stat and read disagree after replacement".into());
    }
    let reused = current.etag.as_deref() == Some(pin)
        && after.etag.as_deref().is_none_or(|etag| etag == pin);
    let different = format!("not-{pin}");
    let stale = if reused {
        mode.check_bytes(layer, addr, Some(pin), NEXT).await?;
        &different
    } else {
        pin
    };
    let result = read(layer, addr, Some(stale), mode.options(NEXT)).await;
    if current.etag.is_none() {
        let answer = contents(result.map_err(explain)?, NEXT).await?;
        if answer.etag.is_some() {
            return Err("only the pinned read returned a validator".into());
        }
    } else {
        let err = result.err().ok_or("stale pin accepted")?;
        let has_identity = matches!(err.context(), Some(ErrorContext::Identity { new_etag }) if new_etag.as_ref() == after.etag.as_ref().or(current.etag.as_ref()) || (new_etag.is_none() && seed.refusal_can_omit_etag()));
        if err.code() != ErrorCode::PreconditionFailed || !has_identity {
            return Err(format!("stale pin: expected identity refusal, got {err:?}"));
        }
    }
    Ok(if before.etag.is_none() {
        Some("stat reports no etag to pin".into())
    } else if unpinned.etag.is_none() || current.etag.is_none() {
        Some("read reports no etag to compare".into())
    } else if after.etag.is_none() {
        // The refusal was still checked against the read's validator; only the
        // stat-versus-read agreement the issue's `new_etag` rule names is out
        // of reach, so the pass is partial.
        Some("stat reports no etag after replacement".into())
    } else if reused {
        Some("replacement retained original validator".into())
    } else {
        None
    })
}

async fn cache_outcome(
    cached: &dyn Layer,
    addr: &Url,
    reads: impl Fn() -> usize,
    served_in_place: impl FnOnce() -> bool,
    fill_reason: impl FnOnce() -> Option<String>,
) -> Check {
    let before = reads();
    let first = read(cached, addr, None, ReadOptions::default())
        .await
        .map_err(explain)?;
    let local = served_in_place();
    let (first, _) = collect(first).await?;
    let filled = reads();
    if filled <= before || first.is_empty() {
        return Err("cold read must reach plugin and return non-empty bytes".into());
    }
    let reason = fill_reason();
    let second = read(cached, addr, None, ReadOptions::default())
        .await
        .map_err(explain)?;
    contents(second, &first).await?;
    if local {
        return Ok(Some(
            "plugin serves object in place as LocalDelegate".into(),
        ));
    }
    if reads() == filled {
        Ok(None)
    } else {
        reason.map(Some).ok_or_else(|| {
            "second read reached plugin; cache gave no reason for refusing the first fill".into()
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RequireIdentityFields(LayerHandle);

    #[async_trait]
    impl Layer for RequireIdentityFields {
        fn name(&self) -> &str {
            self.0.name()
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            self.0.descriptor()
        }

        fn inner_layer(&self) -> Option<&LayerHandle> {
            Some(&self.0)
        }

        async fn stat(
            &self,
            req: Request<StatRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            assert_eq!(req.input.options.fields, InfoFields::ETAG);
            self.0.stat(req, cancel).await
        }
    }

    #[tokio::test]
    async fn identity_drivers_request_etags_from_stat() {
        let config = LayerConfig::from([(
            "test_root".into(),
            ConfigValue::String("test://identity/".into()),
        )]);
        let layer = RequireIdentityFields(
            crate::TestLayerFactory::default()
                .create_backend("test", &config, None)
                .await
                .unwrap(),
        );
        let registry = crate::ScenarioRegistry::with_defaults();
        let address = "test://identity/object".parse().unwrap();
        for mode in [IdentityRead::Whole, IdentityRead::ClosedRange] {
            let pinned = registry
                .get("pinned-read")
                .unwrap()
                .drive_pinned_read(&layer, &address, &(), mode)
                .await;
            assert!(pinned.is_pass(), "{:?}", pinned.outcome);
            let strong = registry
                .get("strong-etag-content")
                .unwrap()
                .drive_strong_etag(&layer, &address, &(), mode)
                .await;
            assert!(strong.is_pass(), "{:?}", strong.outcome);
        }
    }

    #[derive(Clone, Copy)]
    enum ReadIdentity {
        StaleReplacement,
        UntaggedReplacement,
        /// Stat reports no etag at all; reads stay honest.
        ReadOnly,
        /// As `ReadOnly`, but after replacement the layer accepts exactly the
        /// validator the first read reported and nothing else, so only a
        /// driver that pins the observed validator sees an accepted stale pin.
        ReadOnlyAcceptsStale,
        /// Stat loses its etag once the object is replaced; reads stay honest.
        StatDropsEtagAfterReplacement,
    }

    struct ReadIdentityLayer {
        inner: LayerHandle,
        mode: ReadIdentity,
        writes: std::sync::atomic::AtomicUsize,
        first: std::sync::Mutex<Option<String>>,
    }

    #[async_trait]
    impl Layer for ReadIdentityLayer {
        fn name(&self) -> &str {
            self.inner.name()
        }

        fn descriptor(&self) -> LayerKindDescriptor {
            self.inner.descriptor()
        }

        async fn write(
            &self,
            req: Request<WriteRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<WriteResult> {
            let result = self.inner.write(req, cancel).await?;
            self.writes
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Ok(result)
        }

        async fn stat(
            &self,
            req: Request<StatRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ObjectInfo> {
            let mut info = self.inner.stat(req, cancel).await?;
            let replaced = self.writes.load(std::sync::atomic::Ordering::SeqCst) > 1;
            if match self.mode {
                ReadIdentity::ReadOnly | ReadIdentity::ReadOnlyAcceptsStale => true,
                ReadIdentity::StatDropsEtagAfterReplacement => replaced,
                ReadIdentity::StaleReplacement | ReadIdentity::UntaggedReplacement => false,
            } {
                info.etag = None;
            }
            Ok(info)
        }

        async fn read(
            &self,
            mut req: Request<ReadRequest>,
            cancel: Option<CancellationToken>,
        ) -> Result<ReadResult> {
            let replaced = self.writes.load(std::sync::atomic::Ordering::SeqCst) > 1;
            // Copied out so the guard is gone before the read awaits.
            let retained = self.first.lock().unwrap().clone();
            if replaced {
                let accepts_pin = match self.mode {
                    ReadIdentity::StaleReplacement | ReadIdentity::UntaggedReplacement => true,
                    ReadIdentity::ReadOnlyAcceptsStale => {
                        req.input.options.if_match.is_some()
                            && req.input.options.if_match == retained
                    }
                    ReadIdentity::ReadOnly | ReadIdentity::StatDropsEtagAfterReplacement => false,
                };
                if accepts_pin {
                    req.input.options.if_match = None;
                }
            }
            let ReadResult::Bytes { bytes, mut info } = self.inner.read(req, cancel).await? else {
                panic!("TestLayer uses inline bytes");
            };
            if replaced {
                match self.mode {
                    ReadIdentity::StaleReplacement => info.etag = retained,
                    ReadIdentity::UntaggedReplacement => info.etag = None,
                    ReadIdentity::ReadOnly
                    | ReadIdentity::ReadOnlyAcceptsStale
                    | ReadIdentity::StatDropsEtagAfterReplacement => {}
                }
            } else {
                self.first.lock().unwrap().clone_from(&info.etag);
            }
            Ok(ReadResult::Bytes { bytes, info })
        }
    }

    async fn read_identity_probe(mode: ReadIdentity, read_mode: IdentityRead) -> Check {
        let config = LayerConfig::from([(
            "test_root".into(),
            ConfigValue::String("test://identity/".into()),
        )]);
        let layer = ReadIdentityLayer {
            inner: crate::TestLayerFactory::default()
                .create_backend("test", &config, None)
                .await
                .unwrap(),
            mode,
            writes: std::sync::atomic::AtomicUsize::new(0),
            first: std::sync::Mutex::new(None),
        };
        pinned_read(
            &layer,
            &"test://identity/object".parse().unwrap(),
            &(),
            read_mode,
        )
        .await
    }

    #[tokio::test]
    async fn replacement_read_cannot_keep_a_validator_that_stat_changed() {
        for mode in [IdentityRead::Whole, IdentityRead::ClosedRange] {
            assert_eq!(
                read_identity_probe(ReadIdentity::StaleReplacement, mode).await,
                Err("stat and read disagree after replacement".into()),
            );
        }
    }

    #[tokio::test]
    async fn untagged_replacement_checks_bytes_but_skips_refusal_coverage() {
        for mode in [IdentityRead::Whole, IdentityRead::ClosedRange] {
            assert_eq!(
                read_identity_probe(ReadIdentity::UntaggedReplacement, mode).await,
                Ok(Some("read reports no etag to compare".into())),
            );
        }
    }

    #[tokio::test]
    async fn read_only_validator_is_used_for_stale_pin_and_refusal_identity() {
        for mode in [IdentityRead::Whole, IdentityRead::ClosedRange] {
            assert_eq!(
                read_identity_probe(ReadIdentity::ReadOnly, mode).await,
                Ok(Some("stat reports no etag to pin".into())),
            );
            // The layer accepts only the validator the first read reported, so
            // this passes the pin through only if the driver pinned that
            // observed validator rather than a made-up one.
            assert_eq!(
                read_identity_probe(ReadIdentity::ReadOnlyAcceptsStale, mode).await,
                Err("stale pin accepted".into()),
            );
        }
    }

    #[tokio::test]
    async fn stat_losing_its_etag_after_replacement_is_partial_coverage() {
        for mode in [IdentityRead::Whole, IdentityRead::ClosedRange] {
            assert_eq!(
                read_identity_probe(ReadIdentity::StatDropsEtagAfterReplacement, mode).await,
                Ok(Some("stat reports no etag after replacement".into())),
            );
        }
    }
}
