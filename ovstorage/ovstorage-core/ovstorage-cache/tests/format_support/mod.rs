// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

#![allow(dead_code)]
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

pub fn plant_unknown_root_content(root: &Path) {
    let owner = "99999_0123456789abcdef";
    let blob = format!("{:x}", Sha256::digest(b"old"));
    let path = root.join("sha256").join(&blob[..2]).join(&blob[2..]);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"old").unwrap();
    let mut perms = path.metadata().unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(path, perms).unwrap();
    for relative in [
        "ovcache-2/file",
        "ovcache-foo-7/file",
        "stray",
        ".indexes.lock",
        ".writer",
        &format!("indexes/{}", "a".repeat(32)),
        &format!("staging/{owner}-0/.owner"),
        &format!("state/locks/{blob}.lock"),
        &format!("state/processes/{owner}.lock"),
    ] {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, b"").unwrap();
    }
    // Keep journal creation and deletion out of the directory being measured.
    rusqlite::Connection::open(root.join("state/index.sqlite"))
        .unwrap()
        .execute_batch(
            "PRAGMA journal_mode=MEMORY;
             CREATE TABLE schema_version(version INTEGER);
             INSERT INTO schema_version VALUES(3);",
        )
        .unwrap();
}

#[derive(Debug, PartialEq)]
pub struct Entry {
    dir: bool,
    bytes: Vec<u8>,
    modified: SystemTime,
    readonly: bool,
}

pub fn snapshot(root: &Path, skip: &[&str]) -> BTreeMap<PathBuf, Entry> {
    let mut entries = BTreeMap::new();
    for e in fs::read_dir(root).unwrap() {
        let e = e.unwrap();
        if skip.iter().any(|s| e.file_name() == *s) {
            continue;
        }
        let name = PathBuf::from(e.file_name());
        #[cfg(not(windows))]
        let meta = e.metadata().unwrap();
        // Directory listings on Windows can lag the last change to a child.
        #[cfg(windows)]
        let meta = {
            use std::os::windows::fs::OpenOptionsExt;
            const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
            fs::File::options()
                .read(true)
                .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
                .open(e.path())
                .unwrap()
                .metadata()
                .unwrap()
        };
        let dir = meta.is_dir();
        if dir {
            for (child, item) in snapshot(&e.path(), &[]) {
                entries.insert(name.join(child), item);
            }
        }
        entries.insert(
            name,
            Entry {
                dir,
                bytes: if dir {
                    vec![]
                } else {
                    fs::read(e.path()).unwrap()
                },
                modified: meta.modified().unwrap(),
                readonly: meta.permissions().readonly(),
            },
        );
    }
    entries
}

pub fn plant_reserved_files(store: &Path) {
    fs::create_dir_all(store).unwrap();
    fs::write(store.join("use.lock"), b"").unwrap();
    for name in ["budget", "limit"] {
        fs::write(store.join(name), b"invalid").unwrap();
    }
}
