// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use ovstorage_cache::{
    CURRENT_SCHEMA_VERSION, Cache, CacheConfig, FORMAT_DIR, FormatName, parse_format_name,
};
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

#[test]
fn the_name_rule_accepts_and_rejects_the_table() {
    for entry in [
        "ovcache-1",
        "ovcache-2",
        "ovcache-10",
        "ovcache-999999999",
        "ovcache-a-7",
        "ovcache-a1b2-2",
        "ovcache-beta-2",
        "ovcache-ovcache-1",
        &format!("ovcache-{}-1", "a".repeat(32)),
    ] {
        assert!(parse_format_name(entry).is_some(), "{entry:?}");
    }
    for entry in [
        "",
        "ovcache",
        "ovcache-",
        "ovcache-0",
        "ovcache-01",
        "ovcache-0.1",
        "ovcache-1.0",
        "ovcache-1000000000",
        "ovcache-1a",
        "ovcache--1",
        "ovcache-beta",
        "ovcache-beta-",
        "ovcache-beta-0",
        "ovcache-beta-01",
        "ovcache-a-b-1",
        "ovcache-9a-1",
        "ovcache-A-1",
        "ovcache-a_b-1",
        "ovcache-1 ",
        "ovcache-1\n",
        "ovcache-١",
        "Ovcache-1",
        "ovcache1",
        "ov-cache-1",
        "ov_cache-1",
        "foo-1",
        "-1",
        &format!("ovcache-{}-1", "a".repeat(33)),
        "sha256",
        "staging",
        "state",
        "indexes",
        ".indexes.lock",
        ".writer",
    ] {
        assert_eq!(parse_format_name(entry), None, "{entry:?}");
    }
    assert_eq!(
        parse_format_name(FORMAT_DIR),
        Some(FormatName {
            name: "ovcache",
            major: "1"
        })
    );
    assert_eq!(
        parse_format_name("ovcache-beta-2"),
        Some(FormatName {
            name: "ovcache-beta",
            major: "2"
        })
    );
}

fn names(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

fn check(dir: &Path, required: &[&str], optional: &[&str]) {
    let found = names(dir);
    for name in required {
        assert!(found.iter().any(|s| s == name), "{dir:?}: {found:?}");
    }
    for name in found {
        assert!(
            required.contains(&name.as_str()) || optional.contains(&name.as_str()),
            "{dir:?}: {name}"
        );
    }
}
fn hex(s: &str, len: usize) {
    assert_eq!(s.len(), len);
    assert!(
        s.bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
}

#[test]
fn a_store_has_the_frozen_names_open_and_closed() {
    let temp = tempfile::tempdir().unwrap();
    let store = temp.path().join("ovcache-1");
    let state = store.join("state");
    let cas = store.join("sha256");
    let cache = Cache::open(CacheConfig::new(temp.path())).unwrap();
    assert!(!cas.exists());
    cache.put("first", b"first").unwrap();
    assert!(
        cache
            .compare_and_put("second", None, Some(b"second"))
            .unwrap()
    );
    let mut handle = Some(cache);
    for open in [true, false] {
        check(temp.path(), &["ovcache-1"], &[]);
        check(
            &store,
            &["sha256", "staging", "state", "use.lock", "apps"],
            &["budget", "limit"],
        );
        let apps = names(&store.join("apps"));
        assert_eq!(apps.len(), 1);
        hex(apps[0].strip_suffix(".app").unwrap(), 32);
        check(
            &state,
            &["index.sqlite", "locks", "processes"],
            &["index.sqlite-wal", "index.sqlite-shm"],
        );
        let locks = names(&state.join("locks"));
        assert!(locks.contains(&format!("{:x}.lock", Sha256::digest(b"second"))));
        for lock in locks {
            let (stem, ext) = lock.split_once('.').unwrap();
            hex(stem, 64);
            assert!(matches!(ext, "lock" | "tracked-lock" | "live"));
        }
        let mut blobs = 0;
        for shard in names(&cas) {
            hex(&shard, 2);
            for rest in names(&cas.join(&shard)) {
                hex(&rest, 62);
                let path = cas.join(&shard).join(&rest);
                assert!(path.metadata().unwrap().permissions().readonly());
                assert_eq!(
                    format!("{shard}{rest}"),
                    format!("{:x}", Sha256::digest(fs::read(path).unwrap()))
                );
                blobs += 1;
            }
        }
        assert_eq!(blobs, 2);
        let sentinels = state.join("processes");
        let staging = store.join("staging");
        let owners = names(&sentinels);
        let runs = names(&staging);
        assert_eq!(owners.len(), usize::from(open));
        assert_eq!(runs.len(), usize::from(open));
        if open {
            let owner = owners[0].strip_suffix(".lock").unwrap();
            hex(
                owner
                    .strip_prefix(&format!("{}_", std::process::id()))
                    .unwrap(),
                16,
            );
            let file = fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(sentinels.join(&owners[0]))
                .unwrap();
            assert!(fs2::FileExt::try_lock_exclusive(&file).is_err());
            drop(file);
            runs[0]
                .strip_prefix(&format!("{owner}-"))
                .unwrap()
                .parse::<u64>()
                .unwrap();
            check(&staging.join(&runs[0]), &[".owner"], &[]);
            drop(handle.take());
        }
    }
}

#[test]
fn the_schema_version_row_is_three() {
    let temp = tempfile::tempdir().unwrap();
    let _cache = Cache::open(CacheConfig::new(temp.path())).unwrap();
    let conn =
        rusqlite::Connection::open(temp.path().join("ovcache-1/state/index.sqlite")).unwrap();
    let version: i64 = conn
        .query_row("SELECT version FROM schema_version", [], |r| r.get(0))
        .unwrap();
    assert_eq!(version, 3);
    assert_eq!(CURRENT_SCHEMA_VERSION, 3);
}
