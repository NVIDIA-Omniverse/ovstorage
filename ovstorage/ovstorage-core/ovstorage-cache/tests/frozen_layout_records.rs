// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_cache::{BudgetState, Cache, CacheConfig, CacheOptions};
use std::fs;

fn active(bytes: u64) -> BudgetState {
    BudgetState::InForce {
        bytes,
        format: "ovcache-later-1".into(),
    }
}

#[test]
fn budget_grammar_is_frozen() {
    use BudgetState::Invalid;
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("ovcache-later-1")).unwrap();
    let cache = Cache::open(CacheConfig::new(dir.path())).unwrap();
    let cases: &[(&[u8], BudgetState)] = &[
        (b"bytes: 8\nformat: ovcache-later-1\n", active(8)),
        (b"format: ovcache-later-1\nbytes: 8\n", active(8)),
        (
            b"extra: a\nbytes: 8\n\nextra: b\nformat: ovcache-later-1\n",
            active(8),
        ),
        (
            b"bytes: 8\nbytes-x: 9\nformat: ovcache-later-1\n",
            active(8),
        ),
        (b"bytes: 8\nBytes: 9\nformat: ovcache-later-1\n", active(8)),
        (b"bytes: 8\n: 9\nformat: ovcache-later-1\n", active(8)),
        (b"bytes: 8\nformat: ovcache-later-1\nbytes: 1", active(8)),
        (
            b"bytes: 8\nunknown: \xff\nformat: ovcache-later-1\n",
            active(8),
        ),
        (b"bytes: 0\nformat: ovcache-later-1\n", active(0)),
        (
            b"bytes: 18446744073709551615\nformat: ovcache-later-1\n",
            active(u64::MAX),
        ),
        (b"bytes: 8\nbytes: 8\nformat: ovcache-later-1\n", Invalid),
        (
            b"bytes: 8\nformat: ovcache-later-1\nformat: ovcache-later-1\n",
            Invalid,
        ),
        (b"bytes: 8\r\nformat: ovcache-later-1\r\n", Invalid),
        (b"bytes: 08\nformat: ovcache-later-1\n", Invalid),
        (b"bytes: +8\nformat: ovcache-later-1\n", Invalid),
        (
            b"bytes: 18446744073709551616\nformat: ovcache-later-1\n",
            Invalid,
        ),
        (b"bytes: \nformat: ovcache-later-1\n", Invalid),
        (b"bytes: 8\nbytes:9\nformat: ovcache-later-1\n", Invalid),
        (b"bytes: 8\nbytesX: 9\nformat: ovcache-later-1\n", Invalid),
        (b"format: ovcache-later-1\n", Invalid),
        (b"bytes: 8\n", Invalid),
        (b"bytes: 8\nformat: ovcache-later-1", Invalid),
        (b"", Invalid),
        (b"bytes: 8\nformat: \xff\n", Invalid),
        (b"bytes: 8\nformat: .\n", Invalid),
        (b"bytes: 8\nformat: ..\n", Invalid),
        (b"bytes: 8\nformat: Later-Format-1\n", Invalid),
        (b"bytes: 8\nformat: a/b\n", Invalid),
    ];
    for (bytes, state) in cases {
        fs::write(dir.path().join("ovcache-1/budget"), bytes).unwrap();
        assert_eq!(&cache.status().unwrap().budget, state, "{bytes:?}");
    }
}
#[test]
fn record_read_window_is_4096_bytes() {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("ovcache-later-1")).unwrap();
    let cache = Cache::open(CacheConfig::new(dir.path())).unwrap();
    let check = |content: String, state| {
        fs::write(dir.path().join("ovcache-1/budget"), content).unwrap();
        assert_eq!(cache.status().unwrap().budget, state);
    };
    let valid = "bytes: 8\nformat: ovcache-later-1\n";
    for n in [4096, 4097] {
        check(
            format!("{}\n{valid}", "x".repeat(n - valid.len() - 1)),
            if n == 4096 {
                active(8)
            } else {
                BudgetState::Invalid
            },
        );
    }
    for offset in [4088, 4092, 4096, 4100] {
        check(
            format!(
                "{valid}{}\nbytes: 9\n",
                "x".repeat(offset - valid.len() - 1)
            ),
            active(8),
        );
    }
    check(format!("{}\n", "x".repeat(4999)), BudgetState::Invalid);
}
#[test]
fn limit_record_bytes_are_frozen() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = CacheConfig::new(dir.path());
    let path = dir.path().join("ovcache-1/limit");
    for _ in 0..if cfg!(windows) { 10 } else { 1 } {
        drop(
            Cache::open_with_options(
                cfg.clone(),
                CacheOptions {
                    max_bytes: Some(10737418240),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        if path.exists() {
            break;
        }
    }
    assert_eq!(fs::read(path).unwrap(), b"bytes: 10737418240\n");
    assert!(cfg.store_dir().read_dir().unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with("limit.")
    }));
}
