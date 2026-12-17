// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_cache::{Cache, CacheConfig, CacheOptions};
use ovstorage_layer::ErrorCode;
use std::sync::Arc;

fn options(bytes: u64, defaulted: bool) -> CacheOptions {
    CacheOptions {
        max_bytes: Some(bytes),
        max_bytes_defaulted: defaulted,
        ..Default::default()
    }
}

#[test]
fn default_options_carry_no_figure() {
    let options = CacheOptions::default();
    assert_eq!(options.max_bytes, None);
    assert!(!options.max_bytes_defaulted);
    assert_ne!(
        options,
        CacheOptions {
            max_bytes_defaulted: true,
            ..Default::default()
        }
    );
    assert!(format!("{options:?}").contains("max_bytes_defaulted"));
}

fn seed(cfg: &CacheConfig) {
    let cache = Cache::open(cfg.clone()).unwrap();
    for key in ["old", "new"] {
        cache.put(key, b"12345678").unwrap();
    }
    assert!(cache.get("old").unwrap().is_some());
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert!(cache.get("new").unwrap().is_some());
}

#[test]
fn defaulted_figure_evicts_like_a_configured_one() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = CacheConfig::new(dir.path());
    seed(&cfg);
    let cache = Cache::open_with_options(cfg, options(8, true)).unwrap();
    assert!(cache.status().unwrap().total_bytes <= 8);
    assert!(cache.get("new").unwrap().is_some());
    assert!(cache.get("old").unwrap().is_none());
}

#[test]
fn defaulted_figure_does_not_size_staging() {
    for (defaulted, staging, ok) in [
        (false, None, false),
        (true, None, true),
        (true, Some(16), false),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let cache = Arc::new(
            Cache::open_with_options(
                CacheConfig::new(dir.path()),
                CacheOptions {
                    max_streaming_staging_bytes: staging,
                    ..options(64, defaulted)
                },
            )
            .unwrap(),
        );
        let mut stream = cache.begin_streaming_put("key", None).unwrap();
        let result = stream.write_chunk(&[1; 40]);
        if ok {
            result.unwrap()
        } else {
            assert_eq!(result.unwrap_err().code(), ErrorCode::ResourceExhausted)
        }
    }
}

#[test]
fn open_warns_when_a_defaulted_figure_is_below_the_total() {
    for (defaulted, inspect, count) in [(true, false, 1), (false, false, 0), (true, true, 0)] {
        let dir = tempfile::tempdir().unwrap();
        let cfg = CacheConfig::new(dir.path());
        seed(&cfg);
        let open = if inspect {
            Cache::open_for_inspection
        } else {
            Cache::open_with_options
        };
        let (_cache, events) =
            ovstorage_test_log::capture(|| open(cfg, options(8, defaulted)).unwrap());
        assert_eq!(events.iter().filter(|e|e.level()==tracing::Level::WARN && e.message()==Some("cache holds more than the default max_bytes; least recently used entries are evicted")).count(),count);
    }
}
