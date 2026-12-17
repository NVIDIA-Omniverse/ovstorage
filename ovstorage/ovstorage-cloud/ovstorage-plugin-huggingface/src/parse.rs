// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Hub JSON entries → [`ObjectInfo`]. Shared by `stat` (paths-info) and
//! `list` (tree), so the two surfaces cannot drift on identity fields.

use std::time::SystemTime;

use ovstorage_plugin::{
    ChecksumAlgorithm, ChecksumSet, Error, ErrorCode, EtagStrength, ObjectInfo, ObjectKind, Result,
    SystemMetadata, Url, address,
};

use crate::api::{BucketEntry, BucketInfo, TreeEntry};

/// Convert one tree / paths-info entry into an `ObjectInfo` at `address`
/// (already pin-carrying when the operation was pinned).
///
/// Identity choices, deliberately aligned with what the `read` path serves:
/// the etag is the LFS content sha256 when the entry is LFS-backed (the
/// `resolve` 302 reports the same value in `x-linked-etag`), else the git blob
/// oid (the non-LFS `resolve` 200 reports it as `ETag`). `version` is filled
/// only from `lastCommit` (present under `expand=true`) — never fabricated.
///
/// `versioned_address` echoes the caller's own `?revision=` pin when it is an
/// immutable commit sha (the address already names one version, whatever
/// else the request asked for); otherwise it pins a file entry to
/// `?revision=<lastCommit.id>`, the commit that last touched the entry, so
/// the pin names exactly these bytes. A ref such as `main` or `refs/pr/1`
/// selects whatever it points at at the moment, so it is not a pin and is not
/// echoed. Directories carry `None`.
/// The etag a repository entry reports: the LFS content sha256 when the file
/// is an LFS object, else its git blob id. `stat`, `list` and the write-side
/// precondition checks all derive it here, so an `if_match` a caller copied
/// from one answer compares equal in the next.
pub(crate) fn entry_etag(entry: &TreeEntry) -> Option<String> {
    entry
        .lfs
        .as_ref()
        .map(|lfs| lfs.oid.clone())
        .or_else(|| entry.oid.clone())
}

pub(crate) fn entry_info(address: &Url, entry: &TreeEntry) -> Result<ObjectInfo> {
    let kind = match entry.entry_type.as_str() {
        "file" => ObjectKind::File,
        "directory" => ObjectKind::Directory,
        // Unknown discriminator: refuse rather than guess. The raw value is
        // server text and is not echoed.
        _ => {
            return Err(Error::new(
                ErrorCode::Internal,
                "huggingface entry has an unrecognized type",
            ));
        }
    };
    let is_file = kind == ObjectKind::File;
    let etag = entry_etag(entry);
    // Hub LFS oids and Git object ids are content addresses, not validators
    // inferred from an arbitrary token shape.
    let etag_strength = etag
        .as_ref()
        .map_or(EtagStrength::Unspecified, |_| EtagStrength::Strong);
    let mut checksums = ChecksumSet::new();
    if is_file
        && let Some(lfs) = entry.lfs.as_ref()
        && let Some(sha256) = decode_hex_sha256(&lfs.oid)
    {
        checksums.insert(ChecksumAlgorithm::sha256(), sha256);
    }
    let mut system_metadata = SystemMetadata::new();
    if let Some(oid) = entry.oid.as_deref() {
        system_metadata.insert("hf.oid".into(), oid.to_string());
    }
    if let Some(pointer_size) = entry.lfs.as_ref().and_then(|lfs| lfs.pointer_size) {
        system_metadata.insert("hf.lfs.pointer-size".into(), pointer_size.to_string());
    }
    if let Some(last_commit) = entry.last_commit.as_ref() {
        system_metadata.insert("hf.last-commit.id".into(), last_commit.id.clone());
        if let Some(title) = last_commit.title.as_deref() {
            system_metadata.insert("hf.last-commit.title".into(), title.to_string());
        }
    }
    let versioned_address = if is_file {
        match caller_sha_pin(address)? {
            Some(pin) => Some(pin),
            None => entry
                .last_commit
                .as_ref()
                .map(|last_commit| pinned_to(address, &last_commit.id))
                .transpose()?,
        }
    } else {
        None
    };
    Ok(ObjectInfo {
        etag_strength,
        address: address.clone(),
        kind,
        etag,
        version: entry
            .last_commit
            .as_ref()
            .map(|last_commit| last_commit.id.clone()),
        size: if is_file { entry.size } else { None },
        mtime: entry
            .last_commit
            .as_ref()
            .and_then(|last_commit| last_commit.date.as_deref())
            .and_then(parse_rfc3339),
        checksums,
        effective_permissions: None,
        system_metadata: if system_metadata.is_empty() {
            None
        } else {
            Some(system_metadata)
        },
        user_metadata: None,
        modified_by: None,
        versioned_address,
    })
}

/// `address` pinned to one commit. The query is rebuilt so the pin replaces
/// whatever selector the caller spelled.
fn pinned_to(address: &Url, sha: &str) -> Result<Url> {
    let mut base = address.clone();
    base.set_query(None);
    base.set_fragment(None);
    address::with_query_pair(&base, "revision", sha)
}

/// The caller's own `?revision=` pin, re-spelled, when it is an immutable
/// commit sha; `None` for an unpinned address or a mutable ref.
fn caller_sha_pin(address: &Url) -> Result<Option<Url>> {
    let pin = address
        .query_pairs()
        .find(|(key, _)| key == "revision")
        .map(|(_, value)| value.into_owned());
    match pin {
        Some(sha) if is_commit_sha(&sha) => Ok(Some(pinned_to(address, &sha)?)),
        _ => Ok(None),
    }
}

/// A full git object id: 40 lowercase hex digits. Anything else (a branch, a
/// tag, an abbreviated sha) can move or resolve differently later.
pub(crate) fn is_commit_sha(revision: &str) -> bool {
    revision.len() == 40
        && revision
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// The repository root as a directory `ObjectInfo`, from repo-info facts.
pub(crate) fn repo_root_info(address: &Url, sha: Option<String>) -> ObjectInfo {
    ObjectInfo {
        etag_strength: EtagStrength::Unspecified,
        address: address.clone(),
        kind: ObjectKind::Directory,
        etag: None,
        version: sha,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// Convert one bucket tree / paths-info entry into an `ObjectInfo` at
/// `address`. A bucket is flat: a `directory` entry is a key prefix the Hub
/// collapses for the listing, not a node, so it is `DirectoryInferred`. The
/// etag is the Xet content hash, the same value the `resolve` redirect
/// reports, so a `stat → read if_match` round trip holds; it is a content
/// address (equal hashes prove equal bytes) but not a SHA-256 of the object,
/// so it is never published as a checksum. Buckets keep no history, so
/// `version` and `versioned_address` stay `None`.
pub(crate) fn bucket_entry_info(address: &Url, entry: &BucketEntry) -> Result<ObjectInfo> {
    let kind = match entry.entry_type.as_str() {
        "file" => ObjectKind::File,
        "directory" => ObjectKind::DirectoryInferred,
        // Unknown discriminator: refuse rather than guess. The raw value is
        // server text and is not echoed.
        _ => {
            return Err(Error::new(
                ErrorCode::Internal,
                "huggingface bucket entry has an unrecognized type",
            ));
        }
    };
    let is_file = kind == ObjectKind::File;
    let etag = if is_file {
        entry.xet_hash.clone()
    } else {
        None
    };
    let etag_strength = etag
        .as_ref()
        .map_or(EtagStrength::Unspecified, |_| EtagStrength::Strong);
    let mut system_metadata = SystemMetadata::new();
    if let Some(hash) = etag.as_deref() {
        system_metadata.insert("hf.xet-hash".into(), hash.to_string());
    }
    if let Some(uploaded_at) = entry.uploaded_at.as_deref() {
        system_metadata.insert("hf.uploaded-at".into(), uploaded_at.to_string());
    }
    if let Some(content_type) = entry.content_type.as_deref() {
        system_metadata.insert("content-type".into(), content_type.to_string());
        system_metadata.insert("hf.content-type".into(), content_type.to_string());
    }
    Ok(ObjectInfo {
        etag_strength,
        address: address.clone(),
        kind,
        etag,
        version: None,
        size: if is_file { entry.size } else { None },
        // `mtime` is the object's own timestamp; a directory prefix carries
        // only the latest upload beneath it.
        mtime: entry
            .mtime
            .as_deref()
            .or(entry.uploaded_at.as_deref())
            .and_then(parse_rfc3339),
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: if system_metadata.is_empty() {
            None
        } else {
            Some(system_metadata)
        },
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    })
}

/// The bucket root as a directory `ObjectInfo`, from bucket-info facts.
pub(crate) fn bucket_root_info(address: &Url, info: &BucketInfo) -> ObjectInfo {
    let mut system_metadata = SystemMetadata::new();
    if let Some(size) = info.size {
        system_metadata.insert("hf.bucket.size".into(), size.to_string());
    }
    if let Some(total_files) = info.total_files {
        system_metadata.insert("hf.bucket.total-files".into(), total_files.to_string());
    }
    ObjectInfo {
        etag_strength: EtagStrength::Unspecified,
        address: address.clone(),
        kind: ObjectKind::Directory,
        etag: None,
        version: None,
        size: None,
        mtime: info.updated_at.as_deref().and_then(parse_rfc3339),
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: if system_metadata.is_empty() {
            None
        } else {
            Some(system_metadata)
        },
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

/// A bucket key prefix that holds at least one object, as the inferred
/// directory `stat` reports for it.
pub(crate) fn bucket_prefix_info(address: &Url) -> ObjectInfo {
    ObjectInfo {
        etag_strength: EtagStrength::Unspecified,
        address: address.clone(),
        kind: ObjectKind::DirectoryInferred,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        checksums: ChecksumSet::new(),
        effective_permissions: None,
        system_metadata: None,
        user_metadata: None,
        modified_by: None,
        versioned_address: None,
    }
}

pub(crate) fn parse_rfc3339(raw: &str) -> Option<SystemTime> {
    time::OffsetDateTime::parse(raw, &time::format_description::well_known::Rfc3339)
        .ok()
        .map(SystemTime::from)
}

/// Decode a sha256 spelled as exactly 64 ASCII hex digits, in either case;
/// anything else answers `None` rather than a half-decoded digest. The
/// digits are read as bytes, so text of 64 bytes that holds a multi-byte
/// character is refused and never decoded short.
pub(crate) fn decode_hex_sha256(raw: &str) -> Option<Vec<u8>> {
    let digits = raw.as_bytes();
    if digits.len() != 64 {
        return None;
    }
    let nibble = |digit: u8| char::from(digit).to_digit(16).map(|value| value as u8);
    digits
        .chunks_exact(2)
        .map(|pair| Some((nibble(pair[0])? << 4) | nibble(pair[1])?))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{LastCommit, LfsInfo};

    fn address() -> Url {
        ovstorage_plugin::address::parse("hf://models/acme/demo/weights/model.bin").unwrap()
    }

    fn lfs_entry() -> TreeEntry {
        TreeEntry {
            entry_type: "file".into(),
            path: "weights/model.bin".into(),
            oid: Some("45fa7c3d85ee7dd4139adbc056da25ae136a65f2".into()),
            size: Some(69_512_435),
            lfs: Some(LfsInfo {
                oid: "b43f4c2ea569da1d66ca74e26ca8ea4430dfc29195e97144b2d0b4f3f6cafa1c".into(),
                pointer_size: Some(133),
            }),
            last_commit: None,
        }
    }

    #[test]
    fn lfs_files_use_the_content_sha_as_etag_and_checksum() {
        let info = entry_info(&address(), &lfs_entry()).unwrap();
        assert_eq!(info.kind, ObjectKind::File);
        assert_eq!(info.size, Some(69_512_435));
        assert_eq!(
            info.etag.as_deref(),
            Some("b43f4c2ea569da1d66ca74e26ca8ea4430dfc29195e97144b2d0b4f3f6cafa1c")
        );
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        let digest = info.checksums.get(&ChecksumAlgorithm::sha256()).unwrap();
        assert_eq!(digest.len(), 32);
        assert_eq!(digest[0], 0xb4);
        assert_eq!(digest[31], 0x1c);
        let metadata = info.system_metadata.unwrap();
        assert_eq!(
            metadata.get("hf.oid").map(String::as_str),
            Some("45fa7c3d85ee7dd4139adbc056da25ae136a65f2")
        );
        assert_eq!(
            metadata.get("hf.lfs.pointer-size").map(String::as_str),
            Some("133")
        );
    }

    #[test]
    fn plain_files_use_the_blob_oid_and_carry_no_checksum() {
        let entry = TreeEntry {
            lfs: None,
            ..lfs_entry()
        };
        let info = entry_info(&address(), &entry).unwrap();
        assert_eq!(
            info.etag.as_deref(),
            Some("45fa7c3d85ee7dd4139adbc056da25ae136a65f2")
        );
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert!(info.checksums.is_empty());
    }

    #[test]
    fn directory_with_git_tree_oid_is_strong_and_carries_no_size() {
        let entry = TreeEntry {
            entry_type: "directory".into(),
            path: "weights".into(),
            oid: Some("d1".into()),
            size: Some(4096),
            lfs: None,
            last_commit: None,
        };
        let info = entry_info(&address(), &entry).unwrap();
        assert_eq!(info.kind, ObjectKind::Directory);
        assert_eq!(info.etag.as_deref(), Some("d1"));
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert_eq!(info.size, None);
        assert!(info.checksums.is_empty());
    }

    #[test]
    fn repository_root_without_an_etag_is_unspecified() {
        let info = repo_root_info(&address(), Some("deadbeef".into()));
        assert_eq!(info.etag, None);
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
    }

    #[test]
    fn expanded_entries_populate_version_and_mtime() {
        let entry = TreeEntry {
            last_commit: Some(LastCommit {
                id: "deadbeef".into(),
                title: Some("add weights".into()),
                date: Some("2022-04-14T21:04:33.000Z".into()),
            }),
            ..lfs_entry()
        };
        let info = entry_info(&address(), &entry).unwrap();
        assert_eq!(info.version.as_deref(), Some("deadbeef"));
        assert!(info.mtime.is_some());
        let metadata = info.system_metadata.unwrap();
        assert_eq!(
            metadata.get("hf.last-commit.id").map(String::as_str),
            Some("deadbeef")
        );
    }

    fn bucket_file_entry() -> BucketEntry {
        BucketEntry {
            entry_type: "file".into(),
            path: "data/a.bin".into(),
            size: Some(236),
            xet_hash: Some(
                "f4f780a6830d4e3dcca3cf91db648d38576561c21dfaa2f445feecb7a560850f".into(),
            ),
            mtime: Some("2026-08-04T15:55:32.978Z".into()),
            uploaded_at: Some("2026-08-04T15:55:34.421Z".into()),
            content_type: Some("application/json".into()),
        }
    }

    /// The Xet hash is the etag the `resolve` redirect reports for the same
    /// object, so it is `Strong`; it is not a SHA-256, so no checksum is
    /// published from it, and a bucket keeps no history to pin.
    #[test]
    fn bucket_files_use_the_xet_hash_as_a_strong_etag_and_carry_no_checksum() {
        let address = address::parse("hf://buckets/acme/demo/data/a.bin").unwrap();
        let info = bucket_entry_info(&address, &bucket_file_entry()).unwrap();
        assert_eq!(info.kind, ObjectKind::File);
        assert_eq!(
            info.etag.as_deref(),
            Some("f4f780a6830d4e3dcca3cf91db648d38576561c21dfaa2f445feecb7a560850f")
        );
        assert_eq!(info.etag_strength, EtagStrength::Strong);
        assert!(info.checksums.is_empty());
        assert_eq!(info.size, Some(236));
        assert_eq!(info.mtime, parse_rfc3339("2026-08-04T15:55:32.978Z"));
        assert_eq!(info.version, None);
        assert_eq!(info.versioned_address, None);
        let metadata = info.system_metadata.unwrap();
        assert_eq!(
            metadata.get("hf.xet-hash").map(String::as_str),
            Some("f4f780a6830d4e3dcca3cf91db648d38576561c21dfaa2f445feecb7a560850f")
        );
        assert_eq!(
            metadata.get("hf.content-type").map(String::as_str),
            Some("application/json")
        );
        assert_eq!(
            metadata.get("hf.uploaded-at").map(String::as_str),
            Some("2026-08-04T15:55:34.421Z")
        );
    }

    /// A bucket directory is a collapsed key prefix: inferred, sized `None`,
    /// with no etag, and dated by the latest upload beneath it.
    #[test]
    fn bucket_directories_are_inferred_and_dated_by_their_latest_upload() {
        let address = address::parse("hf://buckets/acme/demo/data/").unwrap();
        let entry = BucketEntry {
            entry_type: "directory".into(),
            path: "data".into(),
            size: None,
            xet_hash: None,
            mtime: None,
            uploaded_at: Some("2026-08-04T15:58:19.312Z".into()),
            content_type: None,
        };
        let info = bucket_entry_info(&address, &entry).unwrap();
        assert_eq!(info.kind, ObjectKind::DirectoryInferred);
        assert_eq!(info.size, None);
        assert_eq!(info.etag, None);
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
        assert_eq!(info.mtime, parse_rfc3339("2026-08-04T15:58:19.312Z"));
        assert!(info.checksums.is_empty());
    }

    #[test]
    fn a_bucket_entry_without_a_hash_has_an_unspecified_etag() {
        let address = address::parse("hf://buckets/acme/demo/data/a.bin").unwrap();
        let entry = BucketEntry {
            xet_hash: None,
            ..bucket_file_entry()
        };
        let info = bucket_entry_info(&address, &entry).unwrap();
        assert_eq!(info.etag, None);
        assert_eq!(info.etag_strength, EtagStrength::Unspecified);
        assert!(
            info.system_metadata
                .as_ref()
                .is_none_or(|metadata| !metadata.contains_key("hf.xet-hash"))
        );
    }

    #[test]
    fn an_unrecognized_bucket_entry_type_is_refused_without_echo() {
        let address = address::parse("hf://buckets/acme/demo/x").unwrap();
        let entry = BucketEntry {
            entry_type: "symlink https://evil.example".into(),
            ..bucket_file_entry()
        };
        let err = bucket_entry_info(&address, &entry).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert!(!err.message().contains("evil"));
    }

    /// The bucket root is a real container: a directory dated by the last
    /// change to the bucket's files, carrying the bucket's size and count.
    #[test]
    fn the_bucket_root_is_a_directory_with_bucket_facts() {
        let address = address::parse("hf://buckets/acme/demo/").unwrap();
        let info = bucket_root_info(
            &address,
            &BucketInfo {
                size: Some(692),
                total_files: Some(4),
                updated_at: Some("2026-08-04T15:58:19.312Z".into()),
            },
        );
        assert_eq!(info.kind, ObjectKind::Directory);
        assert_eq!(info.etag, None);
        assert_eq!(info.version, None);
        assert_eq!(info.mtime, parse_rfc3339("2026-08-04T15:58:19.312Z"));
        let metadata = info.system_metadata.unwrap();
        assert_eq!(
            metadata.get("hf.bucket.size").map(String::as_str),
            Some("692")
        );
        assert_eq!(
            metadata.get("hf.bucket.total-files").map(String::as_str),
            Some("4")
        );
        let prefix = bucket_prefix_info(&address);
        assert_eq!(prefix.kind, ObjectKind::DirectoryInferred);
        assert!(prefix.system_metadata.is_none());
    }

    #[test]
    fn an_unrecognized_entry_type_is_refused_without_echo() {
        let entry = TreeEntry {
            entry_type: "symlink https://evil.example".into(),
            ..lfs_entry()
        };
        let err = entry_info(&address(), &entry).unwrap_err();
        assert_eq!(err.code(), ErrorCode::Internal);
        assert!(!err.message().contains("evil.example"));
    }

    const SHA_HEX: &str = "b43f4c2ea569da1d66ca74e26ca8ea4430dfc29195e97144b2d0b4f3f6cafa1c";

    #[test]
    fn a_sha256_decodes_from_64_hex_digits_in_either_case() {
        let lower = decode_hex_sha256(SHA_HEX).unwrap();
        assert_eq!(lower.len(), 32);
        assert_eq!(lower[0], 0xb4);
        assert_eq!(lower[1], 0x3f);
        assert_eq!(lower[31], 0x1c);
        assert_eq!(
            decode_hex_sha256(&SHA_HEX.to_ascii_uppercase()),
            Some(lower)
        );
    }

    #[test]
    fn text_that_is_not_exactly_64_ascii_hex_digits_is_not_a_sha256() {
        // U+061C is two bytes in UTF-8 and U+1F600 is four, so each of the
        // first three is 64 bytes that spell an odd number of characters.
        let two_byte_tail = format!("{}\u{61c}", &SHA_HEX[..62]);
        let four_byte_tail = format!("{}\u{1f600}", &SHA_HEX[..60]);
        let two_byte_head = format!("\u{61c}{}", &SHA_HEX[..62]);
        // 64 characters, 66 bytes.
        let reordered = format!("\u{202e}{}", &SHA_HEX[1..]);
        for raw in [&two_byte_tail, &four_byte_tail, &two_byte_head] {
            assert_eq!(raw.len(), 64);
        }
        let short = &SHA_HEX[..63];
        let long = format!("{SHA_HEX}0");
        let letter = format!("{}g", &SHA_HEX[..63]);
        let signed = format!("+{}", &SHA_HEX[1..]);
        for (what, raw) in [
            ("62 digits and a two-byte character", two_byte_tail.as_str()),
            (
                "60 digits and a four-byte character",
                four_byte_tail.as_str(),
            ),
            ("a two-byte character and 62 digits", two_byte_head.as_str()),
            (
                "64 characters holding a format character",
                reordered.as_str(),
            ),
            ("63 digits", short),
            ("65 digits", long.as_str()),
            ("a letter that is not a hex digit", letter.as_str()),
            ("a sign in place of a digit", signed.as_str()),
            ("no text", ""),
        ] {
            assert_eq!(decode_hex_sha256(raw), None, "{what}");
        }
    }

    #[test]
    fn an_lfs_object_id_that_is_not_a_sha256_is_the_etag_and_no_checksum() {
        let oid = format!("{}\u{61c}", &SHA_HEX[..62]);
        assert_eq!(oid.len(), 64);
        let entry = TreeEntry {
            lfs: Some(LfsInfo {
                oid: oid.clone(),
                pointer_size: Some(133),
            }),
            ..lfs_entry()
        };
        let info = entry_info(&address(), &entry).unwrap();
        assert_eq!(info.etag.as_deref(), Some(oid.as_str()));
        assert!(info.checksums.is_empty());
    }
}
