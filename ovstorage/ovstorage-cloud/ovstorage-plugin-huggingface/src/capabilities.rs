// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! The capability set a connection advertises.

use std::time::Duration;

use ovstorage_plugin::*;

use crate::api::RepoType;
use crate::config::HfConnectionConfig;

/// The capability set one connection advertises on its root, decided once at
/// add time from the parsed configuration and whether the connection carries
/// a token. This is the one place a root's bits are derived, so the installed
/// row and the probe preview agree. A token widens which repositories and
/// buckets answer; unless the configuration refuses mutations, it also adds
/// the commit-backed bits of [`repository_write_capabilities`] on a
/// repository (write, streamed write, delete, copy and rename) and, on a
/// Storage Bucket, the bits of [`bucket_write_capabilities`]: the
/// batch-backed write, streamed write, delete, copy and rename. A Storage
/// Bucket connection that carries a token also advertises the watch set of
/// `with_bucket_watch`, a `read_only` one included: watching is a read. A
/// bucket connection without a token does not, because a change stream has
/// been observed only with one, and a repository never does, because the
/// Hub publishes no change feed for one.
pub fn capabilities_for(config: &HfConnectionConfig, anonymous: bool) -> Capabilities {
    let writable = !anonymous && config.mutations_apply();
    match config.repo_type {
        RepoType::Bucket => {
            let caps = if writable {
                bucket_write_capabilities()
            } else {
                bucket_capabilities()
            };
            if anonymous {
                caps
            } else {
                with_bucket_watch(caps)
            }
        }
        RepoType::Model | RepoType::Dataset | RepoType::Space => {
            if writable {
                repository_write_capabilities()
            } else {
                hf_capabilities()
            }
        }
    }
}

/// The lag a bucket watch advertises between a change and its event. The
/// Hub documents no bound; this is a margin over the slowest delivery
/// measured on an open stream, a little over three seconds. It describes an
/// open stream: a change that lands while the stream is being reopened
/// arrives after the reopen.
pub(crate) const BUCKET_WATCH_MAX_LAG: Duration = Duration::from_secs(30);

/// `caps` with the watch set of a tokened Storage Bucket root:
/// `supports_watch_directory`, the kinds the Hub's change feed reports
/// (`add`, `update` and `delete`, as created, modified and deleted), and
/// [`BUCKET_WATCH_MAX_LAG`]. The feed reports no metadata-only change: a
/// bucket object carries no user metadata.
pub(crate) fn with_bucket_watch(mut caps: Capabilities) -> Capabilities {
    caps.supports_watch_directory = true;
    caps.watch_directory_kinds = ChangeKindSet {
        created: true,
        modified: true,
        deleted: true,
        metadata_changed: false,
    };
    caps.watch_directory_max_lag = Some(BUCKET_WATCH_MAX_LAG);
    caps
}

/// The set a tokened repository connection on a branch advertises: the read
/// set plus the bits a Hub commit backs. Every write is one atomic commit;
/// `parentCommit` turns `Fail`, `MatchEtag` and a delete's `if_match` into a
/// checked compare-and-swap on the branch head. A rename is one commit that
/// moves the file, applied whole or not at all, and no byte of the object
/// leaves the Hub, so `supports_rename`, `supports_server_side_rename` and
/// `supports_atomic_rename` are all true. `supports_copy` says the slot is
/// implemented: a copy of an LFS file is one commit naming an object the Hub
/// already holds, while a copy of a regular file is declined with
/// `Unsupported`, because a commit can place it at a second path only by
/// carrying its bytes, and a stack that emulates copies then moves those
/// bytes through the host. `supports_server_side_copy` therefore stays
/// false: on this root the mechanism depends on the kind of the source.
/// `supports_write_stream` says a streamed body is taken: one that ends
/// within the read-ahead is committed as its bytes are, a longer one is
/// uploaded to the Hub's Xet store as it is read and committed as an LFS
/// file. Write redirects, directory creation and metadata stay false.
pub fn repository_write_capabilities() -> Capabilities {
    let mut caps = hf_capabilities();
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_delete = true;
    caps.writes_are_atomic = true;
    caps.supports_no_overwrite_write = true;
    caps.supports_if_match_write = true;
    caps.supports_if_match_delete = true;
    caps.supports_copy = true;
    caps.supports_rename = true;
    caps.supports_server_side_rename = true;
    caps.supports_atomic_rename = true;
    caps
}

/// The set a tokened Storage Bucket connection advertises: the list bits of
/// [`bucket_capabilities`] plus `supports_write`, `supports_write_stream`,
/// `supports_delete`, `writes_are_atomic`, `supports_copy`,
/// `supports_server_side_copy` and `supports_rename`. A write lands as one
/// object replacement once its batch is accepted, so it is atomic, and a
/// streamed body is uploaded chunk by chunk before that batch. A copy is one
/// batch line naming content the Hub already holds, so no byte passes
/// through the host. A rename is the plugin's own copy followed by a delete,
/// two requests: `supports_rename` says the slot is implemented, and
/// `supports_server_side_rename` and `supports_atomic_rename` stay false
/// because the Hub offers a bucket no rename of its own and the two requests
/// are not one step, where a repository rename is one commit and raises
/// both. The Hub's batch endpoint judges no precondition, so `Fail`,
/// `MatchEtag` and a delete's `if_match` stay false and are refused before
/// any request; write redirects, directory creation and metadata stay false.
pub fn bucket_write_capabilities() -> Capabilities {
    let mut caps = bucket_capabilities();
    caps.supports_write = true;
    caps.supports_write_stream = true;
    caps.supports_delete = true;
    caps.writes_are_atomic = true;
    caps.supports_copy = true;
    caps.supports_server_side_copy = true;
    caps.supports_rename = true;
    caps
}

/// The list bits of a Storage Bucket root: the whole set of an anonymous
/// connection, and the base [`bucket_write_capabilities`] and
/// `with_bucket_watch` widen for a tokened one. A bucket is flat
/// (its directories are key prefixes the tree collapses, so
/// `has_real_directories` stays false) and keeps no history (so the version
/// bits stay false).
pub fn bucket_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_list = true;
    caps.supports_recursive_list = true;
    caps
}

/// The read set every repository root advertises: the whole set for an
/// anonymous, `read_only`, commit-pinned or `refs/`-pinned connection, and the
/// base [`repository_write_capabilities`] widens for a tokened branch. Public
/// so the conformance sweep can pin the advertised set against the
/// implemented one.
pub fn hf_capabilities() -> Capabilities {
    let mut caps = Capabilities::empty();
    caps.supports_list = true;
    // The tree API takes `recursive=true` server-side.
    caps.supports_recursive_list = true;
    // The tree API returns real `type: "directory"` entries.
    caps.has_real_directories = true;
    // Directory entries carry no truthful size, and mtime only under
    // `expand=true` — so `populates_subdirectory_metadata` stays false, and
    // paths-info is the real stat (`wants_list_backed_stat` stays false).
    caps.supports_version_listing = true;
    caps.version_list_order = Some(VersionListOrder::Newest);
    caps
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn config(entries: &[(&str, &str)]) -> HfConnectionConfig {
        let mut map = HashMap::new();
        map.insert("repo_id".into(), ConfigValue::String("acme/demo".into()));
        for (key, value) in entries {
            map.insert((*key).into(), ConfigValue::String((*value).into()));
        }
        crate::__test_only_parse_config(&map).unwrap()
    }

    /// The write set is the read set plus exactly the eleven bits a Hub
    /// commit backs: the six of a write and a delete, the streamed write,
    /// and copy, rename and the two rename mechanism bits. A copy is not
    /// advertised as server-side, and redirects, directories and metadata
    /// stay off.
    #[test]
    fn the_write_set_adds_exactly_the_commit_backed_bits() {
        let mut expected = hf_capabilities();
        expected.supports_write = true;
        expected.supports_write_stream = true;
        expected.supports_delete = true;
        expected.writes_are_atomic = true;
        expected.supports_no_overwrite_write = true;
        expected.supports_if_match_write = true;
        expected.supports_if_match_delete = true;
        expected.supports_copy = true;
        expected.supports_rename = true;
        expected.supports_server_side_rename = true;
        expected.supports_atomic_rename = true;
        assert_eq!(repository_write_capabilities(), expected);
        assert!(!expected.supports_server_side_copy);
        assert!(!expected.supports_write_redirect);
        assert!(!expected.supports_create_directory);
        assert!(!expected.supports_delete_directory);
    }

    /// Only a tokened repository connection on a branch advertises the
    /// commit write set; every other repository shape keeps the read set,
    /// which carries no streamed write, and a bucket never advertises the
    /// repository bits.
    #[test]
    fn only_a_tokened_branch_repository_advertises_writes() {
        assert!(!hf_capabilities().supports_write_stream);
        let branch = config(&[]);
        assert_eq!(
            capabilities_for(&branch, false),
            repository_write_capabilities()
        );
        assert_eq!(capabilities_for(&branch, true), hf_capabilities());
        assert_eq!(
            capabilities_for(&config(&[("read_only", "true")]), false),
            hf_capabilities()
        );
        assert_eq!(
            capabilities_for(
                &config(&[("revision", "0123456789abcdef0123456789abcdef01234567")]),
                false
            ),
            hf_capabilities()
        );
        assert_eq!(
            capabilities_for(&config(&[("revision", "refs/pr/1")]), false),
            hf_capabilities()
        );
        assert_ne!(
            capabilities_for(&config(&[("repo_type", "bucket")]), false),
            repository_write_capabilities()
        );
    }

    /// The bucket write set is the list bits plus exactly seven:
    /// `supports_write`, `supports_write_stream`, `supports_delete`,
    /// `writes_are_atomic`, `supports_copy`, `supports_server_side_copy` and
    /// `supports_rename`. No precondition bit, no rename mechanism or
    /// atomicity bit, no redirects, no directories.
    #[test]
    fn the_bucket_write_set_adds_exactly_the_seven_bits() {
        let mut expected = bucket_capabilities();
        expected.supports_write = true;
        expected.supports_write_stream = true;
        expected.supports_delete = true;
        expected.writes_are_atomic = true;
        expected.supports_copy = true;
        expected.supports_server_side_copy = true;
        expected.supports_rename = true;
        assert_eq!(bucket_write_capabilities(), expected);
        assert!(!expected.supports_no_overwrite_write);
        assert!(!expected.supports_if_match_write);
        assert!(!expected.supports_if_match_delete);
        assert!(!expected.supports_server_side_rename);
        assert!(!expected.supports_atomic_rename);
        assert!(!expected.supports_write_redirect);
        assert!(!expected.supports_create_directory);
        assert!(!expected.supports_delete_directory);
        assert!(!expected.has_real_directories);
        assert!(!expected.supports_version_listing);
    }

    /// Only a tokened bucket connection that is not `read_only` advertises
    /// the bucket write bits; anonymous and `read_only` keep the list bits
    /// as their only operation bits.
    #[test]
    fn only_a_tokened_bucket_advertises_the_bucket_write_set() {
        let bucket = config(&[("repo_type", "bucket")]);
        assert_eq!(
            capabilities_for(&bucket, false),
            with_bucket_watch(bucket_write_capabilities())
        );
        assert_eq!(capabilities_for(&bucket, true), bucket_capabilities());
        let read_only = capabilities_for(
            &config(&[("repo_type", "bucket"), ("read_only", "true")]),
            false,
        );
        assert_eq!(read_only, with_bucket_watch(bucket_capabilities()));
        assert!(!read_only.supports_write && !read_only.supports_delete);
    }

    /// The watch set is on every bucket root added with a token and on no
    /// other root: not on a bucket root added without one, and not on a
    /// repository root of any shape.
    #[test]
    fn tokened_bucket_roots_advertise_the_watch_set_and_anonymous_and_repository_roots_do_not() {
        let watch_fields = |caps: &Capabilities| {
            (
                caps.supports_watch_directory,
                caps.watch_directory_kinds.clone(),
                caps.watch_directory_max_lag,
            )
        };
        let watching = (
            true,
            ChangeKindSet {
                created: true,
                modified: true,
                deleted: true,
                metadata_changed: false,
            },
            Some(Duration::from_secs(30)),
        );
        let silent = (false, ChangeKindSet::empty(), None);

        let bucket = config(&[("repo_type", "bucket")]);
        let read_only_bucket = config(&[("repo_type", "bucket"), ("read_only", "true")]);
        assert_eq!(watch_fields(&capabilities_for(&bucket, false)), watching);
        assert_eq!(
            watch_fields(&capabilities_for(&read_only_bucket, false)),
            watching
        );
        assert_eq!(watch_fields(&capabilities_for(&bucket, true)), silent);
        assert_eq!(
            watch_fields(&capabilities_for(&read_only_bucket, true)),
            silent
        );

        for repository in [
            config(&[]),
            config(&[("repo_type", "dataset")]),
            config(&[("repo_type", "space")]),
            config(&[("read_only", "true")]),
            config(&[("revision", "refs/pr/1")]),
        ] {
            for anonymous in [false, true] {
                assert_eq!(
                    watch_fields(&capabilities_for(&repository, anonymous)),
                    silent
                );
            }
        }
    }

    #[test]
    fn with_bucket_watch_sets_exactly_the_three_watch_fields() {
        for base in [
            bucket_capabilities(),
            bucket_write_capabilities(),
            Capabilities::empty(),
        ] {
            let mut expected = base.clone();
            expected.supports_watch_directory = true;
            expected.watch_directory_kinds = ChangeKindSet {
                created: true,
                modified: true,
                deleted: true,
                metadata_changed: false,
            };
            expected.watch_directory_max_lag = Some(BUCKET_WATCH_MAX_LAG);
            assert_eq!(with_bucket_watch(base), expected);
        }
        assert_eq!(BUCKET_WATCH_MAX_LAG, Duration::from_secs(30));
    }

    #[test]
    fn bucket_roots_advertise_only_the_list_bits() {
        let mut expected = Capabilities::empty();
        expected.supports_list = true;
        expected.supports_recursive_list = true;
        assert_eq!(bucket_capabilities(), expected);
    }

    #[test]
    fn capabilities_advertise_only_the_read_bits() {
        let mut expected = Capabilities::empty();
        expected.supports_list = true;
        expected.supports_recursive_list = true;
        expected.has_real_directories = true;
        expected.supports_version_listing = true;
        expected.version_list_order = Some(VersionListOrder::Newest);
        assert_eq!(hf_capabilities(), expected);
    }
}
