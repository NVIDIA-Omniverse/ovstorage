// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use crate::common::{CacheProbe, build_stack, collect, read_request};
use ovstorage::{ConfigValue, Layer, LayerConfig, Stack};
use ovstorage_plugin_cache::{BYTE_CACHE_KIND, ByteCacheWrapperFactory};
use std::sync::{Arc, atomic::Ordering};
use tracing::Instrument;

async fn build(root: &std::path::Path, max: Option<i64>) -> (Stack, Arc<CacheProbe>) {
    let mut config = LayerConfig::new();
    config.insert(
        "cache_root".into(),
        ConfigValue::String(root.display().to_string()),
    );
    if let Some(max) = max {
        config.insert("max_bytes".into(), ConfigValue::Int(max));
    }
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = build_stack(
        BYTE_CACHE_KIND,
        Arc::new(ByteCacheWrapperFactory::default()),
        backend.clone(),
        config,
    )
    .await
    .unwrap();
    (stack, backend)
}

#[tokio::test]
async fn layer_without_max_bytes_opens_with_the_default() {
    for max in [None, Some(7), Some(0)] {
        let dir = tempfile::tempdir().unwrap();
        let caller = ovstorage_test_log::ThreadLogs::start();
        let logs = ovstorage_test_log::ProcessLogs::start();
        // Identify this build on the blocking pool amid concurrent wrapper tests.
        let root = dir.path().display().to_string();
        let _stack = build(dir.path(), max)
            .instrument(tracing::info_span!("cache_build", test_root = %root))
            .await;
        assert!(
            !caller
                .events()
                .iter()
                .any(|e| e.message() == Some("cache opened"))
        );
        let opened: Vec<_> = logs
            .events()
            .into_iter()
            .filter(|e| {
                e.message() == Some("cache opened")
                    && e.span_fields()
                        .iter()
                        .any(|(key, value)| *key == "test_root" && value == &root)
            })
            .collect();
        assert_eq!(opened.len(), 1);
        assert_eq!(
            opened[0].field("max_bytes"),
            Some(max.unwrap_or(53_687_091_200).to_string().as_str())
        );
        assert_eq!(
            opened[0].field("max_bytes_defaulted"),
            Some(if max.is_none() { "true" } else { "false" })
        );
    }
}

#[tokio::test]
async fn max_bytes_zero_retains_nothing() {
    for (max, reads) in [(Some(0), 2), (None, 1)] {
        let dir = tempfile::tempdir().unwrap();
        let (stack, probe) = build(dir.path(), max).await;
        for _ in 0..2 {
            assert_eq!(
                collect(stack.read(read_request("file:///obj"), None).await.unwrap()).await,
                b"content"
            );
        }
        assert_eq!(probe.reads.load(Ordering::SeqCst), reads);
    }
}
