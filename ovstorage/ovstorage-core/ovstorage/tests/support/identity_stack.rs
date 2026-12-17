// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Common composition for provider identity sweeps. Count reads immediately
//! above the plugin, not network requests (a validating stat can do I/O).

use ovstorage_plugin::*;
use ovstorage_plugin_cache::ByteCacheWrapperFactory;
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;
use ovstorage_plugin_test::{
    Scenario, ScenarioReport,
    identity::{IdentityRead, IdentitySeed},
};
use std::sync::{
    Arc,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};

struct CountReads {
    inner: LayerHandle,
    reads: AtomicUsize,
    local: AtomicBool,
}
#[async_trait::async_trait]
impl Layer for CountReads {
    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }
    fn descriptor(&self) -> LayerKindDescriptor {
        self.inner.descriptor()
    }
    fn name(&self) -> &str {
        self.inner.name()
    }
    async fn read(
        &self,
        req: Request<ReadRequest>,
        cancel: Option<CancellationToken>,
    ) -> Result<ReadResult> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        let result = self.inner.read(req, cancel).await;
        self.local.store(
            matches!(result, Ok(ReadResult::LocalDelegate(_))),
            Ordering::SeqCst,
        );
        result
    }
}

// Each sweep includes this module and selects the entry point for its provider.
#[allow(dead_code)]
pub async fn drive(
    s: &Scenario,
    backend: LayerHandle,
    addr: Url,
    seed: &dyn IdentitySeed,
) -> ScenarioReport {
    drive_paths(s, backend, addr, seed, false).await
}

#[allow(dead_code)]
pub async fn drive_with_ranges(
    s: &Scenario,
    backend: LayerHandle,
    addr: Url,
    seed: &dyn IdentitySeed,
) -> ScenarioReport {
    drive_paths(s, backend, addr, seed, true).await
}

async fn drive_paths(
    s: &Scenario,
    backend: LayerHandle,
    addr: Url,
    seed: &dyn IdentitySeed,
    include_closed_range: bool,
) -> ScenarioReport {
    let counter = Arc::new(CountReads {
        inner: backend,
        reads: AtomicUsize::default(),
        local: AtomicBool::default(),
    });
    let follower = RedirectFollowerWrapperFactory
        .create_wrapper("follower", &LayerConfig::default(), counter.clone(), None)
        .await
        .expect("build redirect follower");
    match s.name {
        "pinned-read" | "read-if-match-stale" | "strong-etag-content" => {
            let probe = async |mode| match s.name {
                "strong-etag-content" => {
                    s.drive_strong_etag(follower.as_ref(), &addr, seed, mode)
                        .await
                }
                _ => {
                    s.drive_pinned_read(follower.as_ref(), &addr, seed, mode)
                        .await
                }
            };
            let whole = probe(IdentityRead::Whole).await;
            if include_closed_range {
                let ranged = probe(IdentityRead::ClosedRange).await;
                if ranged.outcome != whole.outcome {
                    return ScenarioReport::failed(
                        s,
                        format!(
                            "whole: {:?}; closed range: {:?}",
                            whole.outcome, ranged.outcome
                        ),
                        vec![],
                    );
                }
            }
            whole
        }
        "byte-cache-outcome" => {
            seed.put(follower.as_ref(), &addr, b"cache fixture")
                .await
                .expect("seed below cache");
            let root = tempfile::tempdir().unwrap();
            let config = LayerConfig::from([(
                "cache_root".into(),
                ConfigValue::String(root.path().to_str().unwrap().into()),
            )]);
            let cache = ByteCacheWrapperFactory::default()
                .create_wrapper("cache", &config, follower, None)
                .await
                .unwrap();
            let logs = ovstorage_test_log::ThreadLogs::start();
            let address = redact::redact_url(&addr);
            s.drive_cache_outcome(
                cache.as_ref(),
                &addr,
                || counter.reads.load(Ordering::SeqCst),
                || counter.local.load(Ordering::SeqCst),
                || {
                    logs.events_with("reason")
                        .iter()
                        .find(|e| {
                            e.target().starts_with("ovstorage_plugin_cache::")
                                && e.field_text("address") == Some(&address)
                                && e.message()
                                    .is_some_and(|m| m.starts_with("byte cache skipped the fill:"))
                        })
                        .and_then(|e| e.field_text("reason").map(str::to_owned))
                },
            )
            .await
        }
        name => panic!("not an identity scenario: {name}"),
    }
}
