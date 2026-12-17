// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! `MetadataCacheWrapper` behavior: stat-after-list serving, mutation and
//! watch-event invalidation, prefix invalidation, and factory config
//! validation.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use ovstorage::layers::{FileBackendFactory, METADATA_CACHE_KIND};
use ovstorage::wrappers::ext;
use ovstorage::{
    Body, ChecksumAlgorithm, ConfigValue, CopyRequest, CreateDirectoryOptions,
    CreateDirectoryRequest, DeleteDirectoryOptions, DeleteDirectoryRequest, DeleteRequest,
    EffectivePermissions, ErrorCode, InfoFields, Layer, LayerConfig, LayerHandle, LayerSpec,
    ListOptions, ListRequest, MetadataCache, MetadataCacheConfig, ObjectInfo, RenameOptions,
    RenameRequest, Request, Stack, StatOptions, StatRequest, UpdateMetadataRequest, Url,
    WatchDirectoryOptions, WatchDirectoryRequest, WriteOptions, WriteRequest, WriteResult,
    WriteStep,
};
use ovstorage_plugin_cache::MetadataCacheWrapperFactory;

use crate::common::*;

#[tokio::test]
async fn metadata_cache_accepts_watch_invalidation_on_directly_composed_stacks() {
    let config = LayerConfig::from([("watch_invalidation".into(), ConfigValue::Bool(false))]);
    let _stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        CacheProbe::new(b"content", Vec::new()),
        config,
    )
    .await
    .expect("directly composed caches support notification drains");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_serves_stat_after_list() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: Url::parse("file:///d/").unwrap(),
            options: ListOptions::default(),
        }),
    )
    .await;
    let info = stack
        .stat(
            Request::new(StatRequest {
                address: file.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(info.address, file);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    // The per-file Stat entry filled by `list` serves the stat — no backend stat.
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn metadata_cache_fills_stat_from_direct_stat() {
    // An eligible successful direct stat fills the Stat cache under its
    // lookup key — a second equivalent stat hits without delegating, and the
    // usual mutation invalidation removes the entry like a list-filled one.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the second direct stat must be served from the cache"
    );

    stack
        .write(
            Request::new(WriteRequest {
                address: file.clone(),
                body: Body::Bytes(b"x".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "the write must invalidate the direct-stat-filled entry"
    );
}

/// Two credentials for one address must not share a cache row.
///
/// Userinfo is not part of node identity — nothing in ovstorage consults it —
/// so the cache key strips it, which is right for the *address* and wrong on
/// its own for the *row*: `alice:pw` and `mallory:wrong` then produce an
/// identical key, and the second caller is served the `ObjectInfo` the first
/// one was authorized to fetch. `credential_scope` is a digest of the userinfo
/// carried alongside the stripped address to keep the two rows apart.
///
/// **Driven through the wrapper on purpose.** A key-level test constructs the
/// key itself, so it passes whether or not the wrapper ever populates the
/// field — which is exactly how this shipped with `credential_scope` defined,
/// tested, and hardcoded to `None` at all four construction sites.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_does_not_serve_one_credential_from_another() {
    let alice = Url::parse("https://alice:pw@origin/private/x").unwrap();
    let mallory = Url::parse("https://mallory:wrong@origin/private/x").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack.stat(stat_request(&alice), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    stack.stat(stat_request(&alice), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the control: the SAME credential must still be served from the cache, \
         or this test would pass with caching switched off entirely"
    );

    stack.stat(stat_request(&mallory), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "a different credential must reach the backend, not read the first \
         caller's cached ObjectInfo"
    );
}

/// A listing entry and a stat that spell one node differently still meet.
///
/// On a scheme with no authority — a broker route is spelled both `broker:/x`
/// and `broker:///x` in this tree — the parser normalizes neither spelling, so
/// the two reach the cache as distinct strings while `node_key` calls them one
/// node. `find_in_page` matches a File entry by the key form and a directory
/// entry by `node_key`, so if the key form did not collapse them, one page
/// would answer a directory stat and turn the file into an authoritative
/// `NotFound` the backend never sees.
///
/// The assertion is that the stat SUCCEEDS from the listing. A miss here is not
/// a delegation: the page is complete, so it is an error handed to the caller.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_matches_a_listed_entry_across_spellings_of_one_node() {
    let listed = Url::parse("broker:///d/f").unwrap();
    let requested = Url::parse("broker:/d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(listed.clone(), 7)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: Url::parse("broker:/d/").unwrap(),
            options: ListOptions::default(),
        }),
    )
    .await;
    let info = stack
        .stat(stat_request(&requested), None)
        .await
        .expect("the listing holds this object under its other spelling");
    assert_eq!(
        info.address, requested,
        "the answer must come back in the caller's own spelling"
    );
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "the listing answered it; a backend stat would mean the entry was missed"
    );

    // The other half, and the one that decides whether a stale answer can be
    // served: a mutation issued through ONE spelling must reach the row the
    // other spelling filled. Two keys for one node means a write leaves the
    // other row live.
    stack
        .write(
            Request::new(WriteRequest {
                address: listed.clone(),
                body: Body::Bytes(b"x".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&requested), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "a write through one spelling must invalidate the row the other filled"
    );
}

/// A listing's per-item `Stat` rows are scoped to the credential the LISTING
/// was fetched under, not to the entry's own address.
///
/// A listing entry is synthesized by the plugin from the configured root and
/// carries no userinfo — this test's probe spells its entry exactly that way,
/// which is the whole mechanism. Scoping the row on the entry writes every one
/// of them under `None`, so an anonymous `stat` reads a row a credentialed
/// caller's listing filled, and that caller's own later `stat` — which keys on
/// its address's digest — misses the row it just paid for. Both halves are
/// asserted, because each on its own can be satisfied by caching nothing.
///
/// **Driven through the wrapper, not through the key.** The sibling test above
/// records why: `credential_scope` was defined, tested and hardcoded to `None`
/// at every construction site, and only a wrapper-level test could see it.
/// That one drives the direct-stat path and sees neither arm of this one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_scopes_listed_entries_to_the_listing_credential() {
    let entry = Url::parse("https://origin/team/x").unwrap();
    let alice_dir = Url::parse("https://alice:pw@origin/team/").unwrap();
    let alice_entry = Url::parse("https://alice:pw@origin/team/x").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(entry.clone(), 7)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: alice_dir,
            options: ListOptions::default(),
        }),
    )
    .await;
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);

    stack.stat(stat_request(&entry), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "an anonymous stat must reach the backend, not read the row a \
         credentialed caller's listing filled"
    );

    stack.stat(stat_request(&alice_entry), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the control: the credential that fetched the listing must be served \
         from it, or this test would pass with the per-item rows not written \
         at all"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidates_stat_on_write() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: Url::parse("file:///d/").unwrap(),
            options: ListOptions::default(),
        }),
    )
    .await;
    stack
        .write(
            Request::new(WriteRequest {
                address: file.clone(),
                body: Body::Bytes(b"x".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack
        .stat(
            Request::new(StatRequest {
                address: file.clone(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    // The write invalidated the cached Stat — the stat re-hits the backend.
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn metadata_cache_invalidates_direct_stat_on_partial_write() {
    assert_write_invalidates_direct_stat(false, Some(ErrorCode::PartialCompletion)).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_direct_stat_on_successful_write() {
    assert_write_invalidates_direct_stat(false, None).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_direct_stat_on_partial_write_stream() {
    assert_write_invalidates_direct_stat(true, Some(ErrorCode::PartialCompletion)).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_direct_stat_on_successful_write_stream() {
    assert_write_invalidates_direct_stat(true, None).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_parent_list_on_partial_write() {
    assert_write_invalidates_parent_list(false, Some(ErrorCode::PartialCompletion)).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_parent_list_on_successful_write() {
    assert_write_invalidates_parent_list(false, None).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_parent_list_on_partial_write_stream() {
    assert_write_invalidates_parent_list(true, Some(ErrorCode::PartialCompletion)).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_parent_list_on_successful_write_stream() {
    assert_write_invalidates_parent_list(true, None).await;
}

async fn assert_write_invalidates_direct_stat(
    streaming: bool,
    post_commit_error: Option<ErrorCode>,
) {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = metadata_cache_stack(backend.clone()).await;

    let info = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(info.etag.as_deref(), Some("v1"));
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    let cached = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(cached.etag, info.etag);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    assert_committed_write(&stack, &backend, &file, streaming, post_commit_error).await;

    let fresh = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "a committed write must invalidate the direct-stat-filled row"
    );
    assert_eq!(fresh.etag, Some(backend.etag()));
    assert_eq!(fresh.etag.as_deref(), Some("v2"));
}

async fn assert_write_invalidates_parent_list(
    streaming: bool,
    post_commit_error: Option<ErrorCode>,
) {
    let file = Url::parse("file:///d/f").unwrap();
    let unlisted = Url::parse("file:///d/unlisted").unwrap();
    let mut listed = object_info(file.clone(), 7);
    listed.etag = Some("v1".into());
    let backend = CacheProbe::new(b"content", vec![listed]);
    let stack = metadata_cache_stack(backend.clone()).await;

    let items = list_request_items(&stack, list_request("file:///d/")).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].etag.as_deref(), Some("v1"));
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    // Explicit lists delegate; the cached List row answers stat requests.
    // An unlisted sibling has no Stat row, so its miss proves the List is held.
    let error = stack.stat(stat_request(&unlisted), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    let cached = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(cached.etag.as_deref(), Some("v1"));
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);

    assert_committed_write(&stack, &backend, &file, streaming, post_commit_error).await;

    // Check stat before re-listing: the probe's list items are fixed at v1.
    let fresh = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "a committed write must invalidate both the listed Stat row and the containing List row"
    );
    assert_eq!(fresh.etag, Some(backend.etag()));
    assert_eq!(fresh.etag.as_deref(), Some("v2"));
    let fresh_sibling = stack.stat(stat_request(&unlisted), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "the invalidated parent List must not answer the sibling stat"
    );
    assert_eq!(fresh_sibling.etag.as_deref(), Some("v2"));
    list_request_items(&stack, list_request("file:///d/")).await;
    assert_eq!(
        backend.lists.load(Ordering::SeqCst),
        2,
        "the parent listing must reach the backend after a committed write"
    );
}

async fn assert_committed_write(
    stack: &Stack,
    backend: &CacheProbe,
    file: &Url,
    streaming: bool,
    post_commit_error: Option<ErrorCode>,
) {
    backend.set_post_commit_error(post_commit_error);
    let request = Request::new(WriteRequest {
        address: file.clone(),
        body: if streaming {
            stream_body(b"updated")
        } else {
            Body::Bytes(b"updated".to_vec())
        },
        options: WriteOptions::default(),
    });
    let result = if streaming {
        stack.write_stream(request, None).await
    } else {
        stack.write(request, None).await
    };
    match post_commit_error {
        Some(code) => assert_eq!(result.unwrap_err().code(), code),
        None => {
            result.unwrap();
        }
    }
    backend.set_post_commit_error(None);
    assert_eq!(backend.etag(), "v2");
}

#[tokio::test]
async fn metadata_cache_invalidates_stat_on_other_post_commit_errors() {
    for operation in [
        "delete",
        "copy",
        "rename",
        "update_metadata",
        "create_directory",
        "delete_directory",
        "continue_write",
    ] {
        for code in [ErrorCode::CommitAmbiguous, ErrorCode::Transient] {
            let address = Url::parse(if operation.ends_with("directory") {
                "file:///d/sub/"
            } else {
                "file:///d/f"
            })
            .unwrap();
            let source = Url::parse("file:///source/f").unwrap();
            // Directory-form stats bypass the cache. Prime the slashless row
            // while keeping the directory mutation's trailing slash.
            let mut invalidated = vec![Url::parse(&ovstorage::node_spellings(&address).0).unwrap()];
            if operation == "rename" {
                invalidated.push(source.clone());
            }
            if operation == "delete_directory" {
                invalidated.push(Url::parse("file:///d/sub/child").unwrap());
            }
            let backend = CacheProbe::new(b"content", Vec::new());
            let stack = metadata_cache_stack(backend.clone()).await;

            for (index, cached_address) in invalidated.iter().enumerate() {
                let info = stack
                    .stat(stat_request(cached_address), None)
                    .await
                    .unwrap();
                assert_eq!(info.etag.as_deref(), Some("v1"), "{operation}: {code:?}");
                let cached = stack
                    .stat(stat_request(cached_address), None)
                    .await
                    .unwrap();
                assert_eq!(cached.etag, info.etag, "{operation}: {code:?}");
                assert_eq!(
                    backend.stats.load(Ordering::SeqCst),
                    index + 1,
                    "{operation}: {code:?}: the second stat must hit the cache"
                );
            }

            backend.set_post_commit_error(Some(code));
            let result = match operation {
                "delete" => {
                    stack
                        .delete(
                            Request::new(DeleteRequest {
                                address,
                                options: Default::default(),
                            }),
                            None,
                        )
                        .await
                }
                "copy" => stack
                    .copy(
                        Request::new(CopyRequest {
                            source,
                            destination: address,
                            options: Default::default(),
                        }),
                        None,
                    )
                    .await
                    .map(|_| ()),
                "rename" => {
                    stack
                        .rename(
                            Request::new(RenameRequest {
                                source,
                                destination: address,
                                options: RenameOptions::default(),
                            }),
                            None,
                        )
                        .await
                }
                "update_metadata" => stack
                    .update_metadata(
                        Request::new(UpdateMetadataRequest {
                            address,
                            options: Default::default(),
                        }),
                        None,
                    )
                    .await
                    .map(|_| ()),
                "create_directory" => stack
                    .create_directory(
                        Request::new(CreateDirectoryRequest {
                            address,
                            options: CreateDirectoryOptions {},
                        }),
                        None,
                    )
                    .await
                    .map(|_| ()),
                "delete_directory" => {
                    stack
                        .delete_directory(
                            Request::new(DeleteDirectoryRequest {
                                address,
                                options: DeleteDirectoryOptions,
                            }),
                            None,
                        )
                        .await
                }
                "continue_write" => stack
                    .continue_write(empty_continue_write(address.as_str()), None)
                    .await
                    .map(|_| ()),
                _ => unreachable!(),
            };
            let error = result.unwrap_err();
            assert_eq!(error.code(), code, "{operation}");
            assert_eq!(
                error.message(),
                "injected post-commit failure",
                "{operation}"
            );
            assert_eq!(backend.etag(), "v2", "{operation}: {code:?}");

            for (index, cached_address) in invalidated.iter().enumerate() {
                let fresh = stack
                    .stat(stat_request(cached_address), None)
                    .await
                    .unwrap();
                assert_eq!(
                    backend.stats.load(Ordering::SeqCst),
                    invalidated.len() + index + 1,
                    "{operation}: {code:?}: stat of {cached_address} must reach the backend"
                );
                assert_eq!(fresh.etag.as_deref(), Some("v2"), "{operation}: {code:?}");
            }
        }
    }
}

#[tokio::test]
async fn metadata_cache_invalidates_stat_on_dropped_write() {
    assert_dropped_write_invalidates_stat(false).await;
}

#[tokio::test]
async fn metadata_cache_invalidates_stat_on_dropped_write_stream() {
    assert_dropped_write_invalidates_stat(true).await;
}

async fn assert_dropped_write_invalidates_stat(streaming: bool) {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    backend.hang_mutations();
    let stack = metadata_cache_stack(backend.clone()).await;

    let info = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(info.etag.as_deref(), Some("v1"));
    let cached = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(cached.etag, info.etag);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    let request = Request::new(WriteRequest {
        address: file.clone(),
        body: if streaming {
            stream_body(b"updated")
        } else {
            Body::Bytes(b"updated".to_vec())
        },
        options: WriteOptions::default(),
    });
    let deadline = std::time::Duration::from_millis(50);
    let result = if streaming {
        tokio::time::timeout(deadline, stack.write_stream(request, None)).await
    } else {
        tokio::time::timeout(deadline, stack.write(request, None)).await
    };
    result.expect_err("the committed write stays pending until the timeout drops its future");
    assert_eq!(
        backend.etag(),
        "v2",
        "the backend committed before cancellation"
    );

    let fresh = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "dropping the write future must invalidate the cached Stat row"
    );
    assert_eq!(fresh.etag.as_deref(), Some("v2"));
}

#[tokio::test]
async fn metadata_cache_invalidates_stat_on_watch_event() {
    // Cached stat/list metadata is invalidated as watch events flow through
    // `compose_change_event`. The `MetadataCacheWrapper` must map the watch
    // stream and drop the affected entry, so a stat after a watched change
    // re-hits the backend instead of serving stale metadata. Regression — the
    // wrapper delegated `watch_directory` unchanged.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    let mut events = stack
        .watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: Url::parse("file:///d/").unwrap(),
                options: WatchDirectoryOptions {
                    recursive: false,
                    include_metadata_changes: false,
                    poll_interval: std::time::Duration::from_secs(0),
                },
            }),
            None,
        )
        .await
        .unwrap();

    // Fill after the open sweep, while the Created event is still pending.
    list_request_items(&stack, list_request("file:///d/")).await;
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "the stat should be served from the list-filled cache"
    );

    assert!(matches!(
        events.next().unwrap().unwrap(),
        ovstorage::ChangeEvent::Object {
            address,
            kind: ovstorage::ChangeKind::Created,
            ..
        } if address == file
    ));

    // The next stat re-hits the backend — the watch event invalidated the entry.
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the watch event must invalidate the cached stat"
    );
}

/// Build a `metadata_cache` stack over `backend`.
async fn metadata_cache_stack(backend: LayerHandle) -> Stack {
    build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend,
        LayerConfig::new(),
    )
    .await
    .unwrap()
}

async fn metadata_cache_over_file_root(root: &Url) -> Stack {
    let mut file_spec = LayerSpec::backend("file", "file");
    file_spec
        .config
        .insert("root".into(), ConfigValue::String(root.to_string()));

    Stack::builder("cache")
        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::default()))
        .backend_factory(Arc::new(FileBackendFactory))
        .layer(LayerSpec::wrapper("cache", METADATA_CACHE_KIND, "file"))
        .layer(file_spec)
        .build()
        .await
        .unwrap()
}

fn list_request(prefix: &str) -> Request<ListRequest> {
    Request::new(ListRequest {
        prefix: Url::parse(prefix).unwrap(),
        options: ListOptions::default(),
    })
}

fn stat_request(address: &Url) -> Request<StatRequest> {
    Request::new(StatRequest {
        address: address.clone(),
        options: StatOptions::default(),
    })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidates_on_direct_continue_write() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await; // fills Stat(f)
    stack
        .continue_write(empty_continue_write("file:///d/f"), None)
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    // The terminal continue_write invalidated the cached Stat.
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_keeps_cache_on_mid_flight_continue_write() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::redirecting_continue(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await; // fills Stat(f)
    let step = stack
        .continue_write(empty_continue_write("file:///d/f"), None)
        .await
        .unwrap();
    assert!(matches!(step, WriteStep::Redirects(_)));
    stack.stat(stat_request(&file), None).await.unwrap();
    // Mid-flight step left the cached Stat intact — served without a backend stat.
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
}

struct RedirectedCopyProbe {
    inner: LayerHandle,
    continuations: AtomicUsize,
    hang_completion: bool,
}

#[async_trait::async_trait]
impl Layer for RedirectedCopyProbe {
    fn name(&self) -> &str {
        self.inner.name()
    }

    fn descriptor(&self) -> ovstorage::LayerKindDescriptor {
        self.inner.descriptor()
    }

    fn inner_layer(&self) -> Option<&LayerHandle> {
        Some(&self.inner)
    }

    async fn copy(
        &self,
        _request: Request<CopyRequest>,
        _cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<WriteStep> {
        Ok(WriteStep::Redirects(ovstorage::WriteRedirectBatch {
            continuation: b"copy".to_vec(),
            redirects: Vec::new(),
        }))
    }

    async fn continue_write(
        &self,
        request: Request<ovstorage::ContinueWriteRequest>,
        cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<WriteStep> {
        if self.continuations.fetch_add(1, Ordering::SeqCst) == 0 {
            return Ok(WriteStep::Redirects(ovstorage::WriteRedirectBatch {
                continuation: b"continue".to_vec(),
                redirects: Vec::new(),
            }));
        }
        let result = self.inner.continue_write(request, cancel).await?;
        if self.hang_completion {
            std::future::pending::<()>().await;
        }
        Ok(result)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_redirected_copy_drops_destination_subtree_on_completion() {
    assert_redirected_copy_invalidates_destination_subtree(None, false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_redirected_copy_drops_destination_subtree_on_post_commit_error() {
    for code in [ErrorCode::CommitAmbiguous, ErrorCode::Transient] {
        assert_redirected_copy_invalidates_destination_subtree(Some(code), false).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_redirected_copy_drops_destination_subtree_on_dropped_continuation() {
    assert_redirected_copy_invalidates_destination_subtree(None, true).await;
}

/// Metadata refilled while a copy follows redirects stays cached through a
/// non-terminal continuation and is invalidated when the committing future exits.
async fn assert_redirected_copy_invalidates_destination_subtree(
    post_commit_error: Option<ErrorCode>,
    hang_completion: bool,
) {
    let file = Url::parse("file:///e/sub/f").unwrap();
    let missing = Url::parse("file:///e/sub/missing").unwrap();
    let source = Url::parse("file:///d/sub/s").unwrap();
    let sibling = Url::parse("file:///ex/sub/keep").unwrap();
    let items = [&file, &source, &sibling]
        .into_iter()
        .map(|address| {
            let mut info = object_info(address.clone(), 7);
            info.etag = Some("v1".into());
            info
        })
        .collect();
    let backend = CacheProbe::new(b"content", items);
    let stack = metadata_cache_stack(Arc::new(RedirectedCopyProbe {
        inner: backend.clone(),
        continuations: AtomicUsize::new(0),
        hang_completion,
    }))
    .await;

    let WriteStep::Redirects(redirects) = stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap()
    else {
        panic!("the copy starts a redirect sequence");
    };

    list_request_items(&stack, list_request("file:///e/sub/")).await;
    let cached = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(cached.etag.as_deref(), Some("v1"));
    let error = stack.stat(stat_request(&missing), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);

    let mut request = empty_continue_write("file:///e/");
    request.input.redirects = redirects;
    let WriteStep::Redirects(redirects) = stack.continue_write(request, None).await.unwrap() else {
        panic!("the first continuation remains non-terminal");
    };
    let cached = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(cached.etag.as_deref(), Some("v1"));
    let error = stack.stat(stat_request(&missing), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);

    backend.set_post_commit_error(post_commit_error);
    let mut request = empty_continue_write("file:///e/");
    request.input.redirects = redirects;
    if hang_completion {
        let mut completion = Box::pin(stack.continue_write(request, None));
        assert!(futures::poll!(&mut completion).is_pending());
        assert_eq!(backend.etag(), "v2", "the backend commits before dropping");
        drop(completion);
    } else {
        let result = stack.continue_write(request, None).await;
        match post_commit_error {
            Some(code) => assert_eq!(result.unwrap_err().code(), code),
            None => assert!(matches!(result.unwrap(), WriteStep::Done(_))),
        }
    }

    let fresh = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(fresh.etag.as_deref(), Some("v2"));
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    let fresh = stack.stat(stat_request(&missing), None).await.unwrap();
    assert_eq!(fresh.etag.as_deref(), Some("v2"));
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
    for kept in [&source, &sibling] {
        let cached = stack.stat(stat_request(kept), None).await.unwrap();
        assert_eq!(cached.etag.as_deref(), Some("v1"));
    }
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
}

// --- metadata-cache prefix / sibling invalidation ---------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidate_prefix_on_delete_directory() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await; // caches Stat(f)
    // delete_directory drops every cached entry under the prefix.
    stack
        .delete_directory(
            Request::new(DeleteDirectoryRequest {
                address: Url::parse("file:///d/").unwrap(),
                options: DeleteDirectoryOptions,
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidates_stat_on_rename() {
    let src = Url::parse("file:///d/src").unwrap();
    let dest = Url::parse("file:///d/dest").unwrap();
    let backend = CacheProbe::new(
        b"content",
        vec![object_info(src.clone(), 7), object_info(dest.clone(), 7)],
    );
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await; // caches both Stats
    stack
        .rename(
            Request::new(RenameRequest {
                source: src.clone(),
                destination: dest.clone(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&src), None).await.unwrap();
    stack.stat(stat_request(&dest), None).await.unwrap();
    // rename invalidated both the source and destination Stat entries.
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
}

/// After a successful populated-directory rename through the native file backend,
/// stat must not return the cached old child's address, size, or etag.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_real_file_directory_rename_drops_old_child_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    let stack = metadata_cache_over_file_root(&root).await;
    let dir = root.join("dir/").unwrap();
    let child = root.join("dir/a").unwrap();
    let dir2 = root.join("dir2/").unwrap();
    let moved = root.join("dir2/a").unwrap();

    stack
        .write(
            Request::new(WriteRequest {
                address: child.clone(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: dir.clone(),
            options: ListOptions::default(),
        }),
    )
    .await;
    let info = stack.stat(stat_request(&child), None).await.unwrap();
    assert_eq!(info.address, child);
    assert_eq!(info.size, Some(7));

    stack
        .rename(
            Request::new(RenameRequest {
                source: dir,
                destination: dir2.clone(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        stack
            .stat(stat_request(&child), None)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    let info = stack.stat(stat_request(&moved), None).await.unwrap();
    assert_eq!(info.address, moved);
    assert_eq!(info.size, Some(7));
    let entries = list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: dir2,
            options: ListOptions::default(),
        }),
    )
    .await;
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].address, moved);
}

/// A single-file rename invalidates the cached source stat through the same stack.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_real_file_single_file_rename_drops_old_metadata() {
    let tmp = tempfile::tempdir().unwrap();
    let root = Url::from_directory_path(tmp.path()).unwrap();
    let stack = metadata_cache_over_file_root(&root).await;
    let source = root.join("f1").unwrap();
    let destination = root.join("f2").unwrap();

    stack
        .write(
            Request::new(WriteRequest {
                address: source.clone(),
                body: Body::Bytes(b"payload".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&source), None).await.unwrap();
    stack
        .rename(
            Request::new(RenameRequest {
                source: source.clone(),
                destination: destination.clone(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();

    assert_eq!(
        stack
            .stat(stat_request(&source), None)
            .await
            .unwrap_err()
            .code(),
        ErrorCode::NotFound
    );
    let info = stack.stat(stat_request(&destination), None).await.unwrap();
    assert_eq!(info.address, destination);
    assert_eq!(info.size, Some(7));
}

/// Renaming a directory drops its descendant Stat rows; retaining them serves
/// stale source metadata with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_rename_drops_source_descendant_stats() {
    let file = Url::parse("file:///d/sub/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await;
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// Renaming onto a directory drops destination descendant Stat rows; retaining
/// them serves stale destination metadata with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_rename_drops_destination_descendant_stats() {
    let file = Url::parse("file:///e/g").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///e/")).await;
    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// Renaming a directory drops its sub-directory List rows; retaining them
/// returns a stale NotFound for an unlisted descendant with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_rename_drops_sub_directory_listings_under_the_source() {
    let file = Url::parse("file:///d/sub/f").unwrap();
    let missing = Url::parse("file:///d/sub/missing").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file, 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/sub/")).await;
    let error = stack.stat(stat_request(&missing), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&missing), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// Directory spellings without trailing slashes also drop descendant Stat rows;
/// retaining them serves stale source metadata with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_rename_of_a_bare_directory_spelling_drops_descendants() {
    let file = Url::parse("file:///d/sub/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await;
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d").unwrap(),
                destination: Url::parse("file:///e").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// Renaming a directory preserves sibling subtrees while dropping source
/// descendants, which otherwise serve stale metadata with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_rename_spares_sibling_subtrees() {
    let file = Url::parse("file:///d/f").unwrap();
    let kept = Url::parse("file:///keep/h").unwrap();
    let backend = CacheProbe::new(
        b"content",
        vec![object_info(file.clone(), 7), object_info(kept.clone(), 7)],
    );
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await;
    stack
        .rename(
            Request::new(RenameRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&kept), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// Copying onto a directory drops destination descendant Stat rows; retaining
/// them serves stale destination metadata with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_copy_drops_destination_descendant_stats() {
    let file = Url::parse("file:///e/g").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///e/")).await;
    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// Copying onto a directory drops its sub-directory List rows; retaining them
/// returns a stale NotFound for an unlisted descendant with zero backend calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_copy_drops_sub_directory_listings_under_the_destination() {
    let file = Url::parse("file:///e/sub/f").unwrap();
    let missing = Url::parse("file:///e/sub/missing").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file, 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///e/sub/")).await;
    let error = stack.stat(stat_request(&missing), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack
        .copy(
            Request::new(CopyRequest {
                source: Url::parse("file:///d/").unwrap(),
                destination: Url::parse("file:///e/").unwrap(),
                options: Default::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&missing), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// A file rename preserves sibling Stat rows while invalidating both named
/// files; this control guards against widening the descendant sweep to siblings
/// and against serving stale source or destination metadata with zero calls.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_file_rename_spares_siblings() {
    let src = Url::parse("file:///d/src").unwrap();
    let dest = Url::parse("file:///d/dest").unwrap();
    let other = Url::parse("file:///d/other").unwrap();
    let backend = CacheProbe::new(
        b"content",
        vec![
            object_info(src.clone(), 7),
            object_info(dest.clone(), 7),
            object_info(other.clone(), 7),
        ],
    );
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await;
    stack
        .rename(
            Request::new(RenameRequest {
                source: src.clone(),
                destination: dest.clone(),
                options: RenameOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&other), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack.stat(stat_request(&src), None).await.unwrap();
    stack.stat(stat_request(&dest), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
}

/// The caller-driven sweep drops the stat rows a listing filled, so the next
/// `stat` of an entry under the swept prefix goes to the backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidate_cached_metadata_subtree_drops_stat_rows() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await; // caches Stat(f)
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0, "the row serves it");

    stack
        .root()
        .invalidate_cached_metadata_subtree(&Url::parse("file:///d/").unwrap());
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

/// The sweep drops the cached listing that CONTAINS the swept address, not
/// only the rows under it. Without that, the parent page a `list` cached would
/// still answer a stat of the address the caller just asked to forget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidate_cached_metadata_subtree_drops_the_containing_listing() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///d/")).await; // caches List(d/) + Stat(f)
    stack.root().invalidate_cached_metadata_subtree(&file);
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the parent listing must not answer a stat of the swept address"
    );
    assert_eq!(
        backend.lists.load(Ordering::SeqCst),
        1,
        "answering it took a backend stat, not a fresh listing"
    );
}

/// A sweep of a subtree leaves a sibling subtree's rows alone: the scope is
/// the address and its descendants, nothing wider.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidate_cached_metadata_subtree_spares_siblings() {
    let kept = Url::parse("file:///keep/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(kept.clone(), 7)]);
    let stack = metadata_cache_stack(backend.clone()).await;

    list_request_items(&stack, list_request("file:///keep/")).await;
    stack
        .root()
        .invalidate_cached_metadata_subtree(&Url::parse("file:///drop/").unwrap());
    stack.stat(stat_request(&kept), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "a sibling subtree's rows survive the sweep"
    );
}

/// The sweep clears EVERY metadata cache below the entry point, not only the
/// first: the wrapper forwards to its inner layer after clearing itself. With
/// that forwarding deleted, the single-wrapper tests above would all still
/// pass while a lower cache kept serving the stale rows the trait doc
/// promises are gone, so this one stacks two wrappers and proves the next
/// stat crosses BOTH to reach the backend.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn metadata_cache_invalidate_cached_metadata_subtree_reaches_a_stacked_lower_cache() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = Stack::builder("outer")
        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::default()))
        .backend_factory(Arc::new(SharedBackendFactory {
            backend: backend.clone(),
        }))
        .layer(LayerSpec::wrapper("outer", METADATA_CACHE_KIND, "inner"))
        .layer(LayerSpec::wrapper("inner", METADATA_CACHE_KIND, "backend"))
        .layer(LayerSpec::backend("backend", PROBE_KIND))
        .build()
        .await
        .unwrap();

    list_request_items(&stack, list_request("file:///d/")).await; // warms BOTH caches
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0, "the rows serve it");

    stack
        .root()
        .invalidate_cached_metadata_subtree(&Url::parse("file:///d/").unwrap());
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "after the sweep the stat must cross both caches to the backend, \
         not be answered by the inner one"
    );
}

#[tokio::test]
async fn metadata_cache_factory_rejects_negative_ttl() {
    let backend = CacheProbe::new(b"", Vec::new());
    let mut config = LayerConfig::new();
    config.insert("ttl_seconds".into(), ConfigValue::Int(-5));
    let error = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend,
        config,
    )
    .await
    .err()
    .expect("negative ttl_seconds must fail the build");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
}

/// A backend whose root opts into list-backed stat
/// (`wants_list_backed_stat` + `supports_list`), counting `stat`/`list`
/// calls so the wrapper's routing between the two is observable.
struct ListBackedProbe {
    items: Vec<ObjectInfo>,
    opted_in: bool,
    list_entry_fields: InfoFields,
    stat_fields: InfoFields,
    checkpoint_facts: bool,
    field_error: Mutex<Option<(InfoFields, ErrorCode)>>,
    /// The route the probe publishes. Parameterized so a scheme that carries
    /// userinfo can be exercised; `file:` cannot.
    root: &'static str,
    /// When set, the listing stream fails after its entries instead of
    /// ending naturally, so it never completes.
    interrupted: bool,
    stats: AtomicUsize,
    lists: AtomicUsize,
    /// Every `StatOptions` the wrapper sent down, in call order.
    seen_stat_options: Mutex<Vec<StatOptions>>,
    /// Every `ListOptions` the wrapper sent down, in call order.
    seen_list_options: Mutex<Vec<ListOptions>>,
}

impl ListBackedProbe {
    fn new(items: Vec<ObjectInfo>, opted_in: bool) -> Arc<Self> {
        Arc::new(Self::base(items, opted_in))
    }

    fn base(items: Vec<ObjectInfo>, opted_in: bool) -> Self {
        Self {
            items,
            opted_in,
            list_entry_fields: InfoFields::empty(),
            stat_fields: InfoFields::empty(),
            checkpoint_facts: false,
            field_error: Mutex::new(None),
            root: "file:///d/",
            interrupted: false,
            stats: AtomicUsize::new(0),
            lists: AtomicUsize::new(0),
            seen_stat_options: Mutex::new(Vec::new()),
            seen_list_options: Mutex::new(Vec::new()),
        }
    }

    fn s3(items: Vec<ObjectInfo>, opted_in: bool) -> Arc<Self> {
        let list_entry_fields = InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG;
        Arc::new(Self {
            root: "s3://bucket/",
            list_entry_fields,
            stat_fields: list_entry_fields | InfoFields::VERSION | InfoFields::USER_METADATA,
            ..Self::base(items, opted_in)
        })
    }

    fn with_checkpoint_facts(items: Vec<ObjectInfo>, opted_in: bool) -> Arc<Self> {
        Arc::new(Self {
            checkpoint_facts: true,
            ..Self::base(items, opted_in)
        })
    }

    fn rooted(root: &'static str, items: Vec<ObjectInfo>, opted_in: bool) -> Arc<Self> {
        Arc::new(Self {
            root,
            ..Self::base(items, opted_in)
        })
    }

    fn interrupted(items: Vec<ObjectInfo>, opted_in: bool) -> Arc<Self> {
        Arc::new(Self {
            interrupted: true,
            ..Self::base(items, opted_in)
        })
    }

    fn stat_options_seen(&self) -> Vec<StatOptions> {
        self.seen_stat_options.lock().unwrap().clone()
    }

    fn list_options_seen(&self) -> Vec<ListOptions> {
        self.seen_list_options.lock().unwrap().clone()
    }
}

/// The pin the probe reports for `address` when asked: the node without the
/// caller's credential, selected at one fixed version.
fn probe_pin(address: &Url) -> Url {
    let mut pin = address.clone();
    let _ = pin.set_username("");
    let _ = pin.set_password(None);
    pin.set_query(Some("versionId=7"));
    pin
}

fn head_facts(info: ObjectInfo) -> ObjectInfo {
    ObjectInfo {
        etag: Some("head".into()),
        size: Some(7),
        mtime: Some(UNIX_EPOCH + Duration::from_secs(2)),
        versioned_address: None,
        ..info
    }
}

fn checkpoint_facts(info: ObjectInfo) -> ObjectInfo {
    ObjectInfo {
        etag: Some("checkpoint".into()),
        size: Some(3),
        mtime: Some(UNIX_EPOCH + Duration::from_secs(1)),
        versioned_address: Some(probe_pin(&info.address)),
        ..info
    }
}

fn stat_with(address: &Url, options: StatOptions) -> Request<StatRequest> {
    Request::new(StatRequest {
        address: address.clone(),
        options,
    })
}

fn stat_fields(fields: InfoFields) -> StatOptions {
    StatOptions {
        fields,
        versioned_address: false,
    }
}

fn pinned() -> StatOptions {
    StatOptions {
        fields: InfoFields::empty(),
        versioned_address: true,
    }
}

#[async_trait::async_trait]
impl Layer for ListBackedProbe {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> ovstorage::LayerKindDescriptor {
        backend_descriptor(PROBE_KIND)
    }

    async fn root_info_for(
        &self,
        _url: &Url,
        _cx: &ovstorage::Extensions,
        _cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ovstorage::RootInfo> {
        let mut root = test_root(self.root);
        root.capabilities.supports_list = true;
        root.capabilities.wants_list_backed_stat = self.opted_in;
        root.capabilities.list_entry_fields = self.list_entry_fields;
        root.capabilities.stat_fields = self.stat_fields;
        Ok(root)
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        _cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ObjectInfo> {
        self.stats.fetch_add(1, Ordering::SeqCst);
        self.seen_stat_options
            .lock()
            .unwrap()
            .push(request.input.options.clone());
        let mut info = object_info(request.input.address, 7);
        if self.checkpoint_facts {
            return Ok(if request.input.options.versioned_address {
                checkpoint_facts(info)
            } else {
                head_facts(info)
            });
        }
        if request.input.options.versioned_address {
            info.versioned_address = Some(probe_pin(&info.address));
        }
        let fields = self.stat_fields | request.input.options.fields;
        if let Some((unavailable, code)) = *self.field_error.lock().unwrap()
            && fields.intersects(unavailable)
        {
            return Err(ovstorage::Error::new(
                code,
                "requested metadata unavailable",
            ));
        }
        if fields.contains(InfoFields::CHECKSUMS) {
            info.checksums
                .insert(ChecksumAlgorithm::crc32c(), vec![1, 2, 3, 4]);
        }
        if fields.contains(InfoFields::VERSION) {
            info.version = Some("7".into());
        }
        if fields.contains(InfoFields::USER_METADATA) {
            info.user_metadata = Some([("tag".into(), "blue".into())].into());
        }
        if fields.contains(InfoFields::PERMISSIONS) {
            info.effective_permissions = Some(EffectivePermissions::READ);
        }
        Ok(info)
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        _cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ovstorage::ListStream> {
        self.lists.fetch_add(1, Ordering::SeqCst);
        let versioned_address = request.input.options.versioned_address;
        self.seen_list_options
            .lock()
            .unwrap()
            .push(request.input.options);
        let mut entries: Vec<ovstorage::Result<ObjectInfo>> = self
            .items
            .iter()
            .cloned()
            .map(|info| {
                Ok(match (self.checkpoint_facts, versioned_address) {
                    (false, _) => info,
                    (true, true) => checkpoint_facts(info),
                    (true, false) => head_facts(info),
                })
            })
            .collect();
        if self.interrupted {
            entries.push(Err(ovstorage::Error::new(
                ErrorCode::Transient,
                "listing interrupted before completion",
            )));
        }
        Ok(Box::pin(futures::stream::iter(entries)))
    }

    async fn write(
        &self,
        request: Request<WriteRequest>,
        _cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<WriteResult> {
        Ok(WriteResult {
            info: object_info(request.input.address, 0),
        })
    }
}

#[tokio::test]
async fn caller_listing_fills_item_rows_with_the_declared_fields() {
    let parent = Url::parse("s3://bucket/d/").unwrap();
    let file = parent.join("f").unwrap();
    let item = head_facts(object_info(file.clone(), 7));
    let backend = ListBackedProbe::s3(vec![item.clone()], false);
    let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::with_cache(cache.clone())),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    list_request_items(&stack, list_request(parent.as_str())).await;
    // Drop the parent page so only the per-item row can answer.
    cache.invalidate_address(&parent);
    let fields = InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG;
    let info = stack
        .stat(stat_with(&file, stat_fields(fields)), None)
        .await
        .unwrap();
    assert_eq!(info, item);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn requested_listing_fields_cover_only_the_files_that_supplied_them() {
    let parent = Url::parse("s3://bucket/d/").unwrap();
    let listed = ObjectInfo {
        user_metadata: Some([("tag".into(), "listed".into())].into()),
        ..object_info(parent.join("f").unwrap(), 7)
    };
    let sibling = object_info(parent.join("g").unwrap(), 7);
    let fields = InfoFields::USER_METADATA;

    for keep_parent in [false, true] {
        let backend = ListBackedProbe::s3(vec![listed.clone(), sibling.clone()], false);
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let stack = build_stack(
            METADATA_CACHE_KIND,
            Arc::new(MetadataCacheWrapperFactory::with_cache(cache.clone())),
            backend.clone(),
            LayerConfig::new(),
        )
        .await
        .unwrap();
        list_items_with(
            &stack,
            &parent,
            ListOptions {
                fields,
                ..ListOptions::default()
            },
        )
        .await;
        assert_eq!(backend.list_options_seen()[0].fields, fields);
        if keep_parent {
            cache.invalidate_address(&listed.address);
            cache.invalidate_address(&sibling.address);
        } else {
            cache.invalidate_address(&parent);
        }

        let info = stack
            .stat(stat_with(&listed.address, stat_fields(fields)), None)
            .await
            .unwrap();
        assert_eq!(info.user_metadata, listed.user_metadata);
        assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
        let info = stack
            .stat(stat_with(&sibling.address, stat_fields(fields)), None)
            .await
            .unwrap();
        assert_eq!(info.user_metadata.unwrap()["tag"], "blue");
        assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
        assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn a_listed_digest_only_covers_checksums_when_the_root_guarantees_the_set() {
    let parent = Url::parse("file:///d/").unwrap();
    let file = parent.join("f").unwrap();
    let mut listed = object_info(file.clone(), 7);
    listed
        .checksums
        .insert(ChecksumAlgorithm::md5(), vec![0; 16]);
    for declared in [InfoFields::empty(), InfoFields::CHECKSUMS] {
        for keep_parent in [false, true] {
            let backend = Arc::new(ListBackedProbe {
                list_entry_fields: declared,
                ..ListBackedProbe::base(vec![listed.clone()], false)
            });
            let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
            let stack = build_stack(
                METADATA_CACHE_KIND,
                Arc::new(MetadataCacheWrapperFactory::with_cache(cache.clone())),
                backend.clone(),
                LayerConfig::new(),
            )
            .await
            .unwrap();
            let items = list_items_with(
                &stack,
                &parent,
                ListOptions {
                    fields: InfoFields::CHECKSUMS,
                    ..ListOptions::default()
                },
            )
            .await;
            assert_eq!(items[0].checksums, listed.checksums);
            cache.invalidate_address(if keep_parent { &file } else { &parent });
            let info = stack
                .stat(stat_with(&file, stat_fields(InfoFields::CHECKSUMS)), None)
                .await
                .unwrap();
            if declared.is_empty() {
                assert_eq!(
                    info.checksums.get(&ChecksumAlgorithm::crc32c()),
                    Some([1, 2, 3, 4].as_slice())
                );
                assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
            } else {
                assert_eq!(info.checksums, listed.checksums);
                assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
            }
        }
    }
}

#[tokio::test]
async fn fields_missing_from_a_listing_reach_stat_without_relisting() {
    let parent = Url::parse("s3://bucket/d/").unwrap();
    let file = parent.join("f").unwrap();
    let backend = ListBackedProbe::s3(vec![object_info(file.clone(), 7)], true);
    let stack = metadata_cache_stack(backend.clone()).await;
    list_request_items(&stack, list_request(parent.as_str())).await;

    for (expected_stats, field) in [(1, InfoFields::VERSION), (2, InfoFields::PERMISSIONS)] {
        let info = stack
            .stat(stat_with(&file, stat_fields(field)), None)
            .await
            .unwrap();
        assert_eq!(info.version.as_deref(), Some("7"));
        if field == InfoFields::PERMISSIONS {
            assert_eq!(info.effective_permissions, Some(EffectivePermissions::READ));
        }
        assert_eq!(backend.stats.load(Ordering::SeqCst), expected_stats);
        assert!(
            backend.stat_options_seen()[expected_stats - 1]
                .fields
                .contains(field)
        );
        assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    }
}

#[tokio::test]
async fn stacked_caches_request_every_field_credited_to_a_pinned_stat() {
    let parent = Url::parse("s3://bucket/d/").unwrap();
    let file = parent.join("f").unwrap();
    let item = ObjectInfo {
        versioned_address: Some(probe_pin(&file)),
        ..object_info(file.clone(), 7)
    };
    let backend = ListBackedProbe::s3(vec![item.clone()], false);
    let inner = metadata_cache_stack(backend.clone()).await;
    let listed = list_items_with(
        &inner,
        &parent,
        ListOptions {
            versioned_address: true,
            ..ListOptions::default()
        },
    )
    .await;
    assert_eq!(listed, [item]);

    let outer = Stack::builder("outer")
        .wrapper_factory(Arc::new(MetadataCacheWrapperFactory::default()))
        .attach("inner", inner.root().clone())
        .layer(LayerSpec::wrapper("outer", METADATA_CACHE_KIND, "inner"))
        .build()
        .await
        .unwrap();
    for fields in [InfoFields::SIZE, InfoFields::USER_METADATA] {
        let options = StatOptions { fields, ..pinned() };
        let info = outer.stat(stat_with(&file, options), None).await.unwrap();
        assert_eq!(info.size, Some(7));
        assert_eq!(info.versioned_address, Some(probe_pin(&file)));
        if fields == InfoFields::USER_METADATA {
            assert_eq!(info.user_metadata.unwrap()["tag"], "blue");
        }
    }
    assert_eq!(
        backend.stat_options_seen(),
        [StatOptions {
            fields: backend.stat_fields,
            ..pinned()
        }]
    );
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fresh_listing_serves_covered_stats_for_siblings_on_opted_in_routes() {
    let file = Url::parse("s3://bucket/d/f").unwrap();
    let sibling = file.join("g").unwrap();
    let items = [
        head_facts(object_info(file.clone(), 7)),
        head_facts(object_info(sibling, 7)),
    ];
    let fields = InfoFields::SIZE | InfoFields::MTIME | InfoFields::ETAG;
    let backend = ListBackedProbe::s3(items.to_vec(), true);
    let stack = metadata_cache_stack(backend.clone()).await;
    for item in &items {
        let info = stack
            .stat(stat_with(&item.address, stat_fields(fields)), None)
            .await
            .unwrap();
        assert_eq!(&info, item);
        assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
        assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    }

    let backend = ListBackedProbe::s3(items.to_vec(), false);
    let stack = metadata_cache_stack(backend.clone()).await;
    stack
        .stat(stat_with(&file, stat_fields(fields)), None)
        .await
        .unwrap();
    assert_eq!(backend.lists.load(Ordering::SeqCst), 0);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.stat_options_seen(),
        [stat_fields(backend.stat_fields)]
    );
}

#[tokio::test]
async fn absent_listing_entry_answers_not_found_only_for_covered_fields() {
    let missing = Url::parse("s3://bucket/d/missing").unwrap();
    let backend = ListBackedProbe::s3(Vec::new(), true);
    let stack = metadata_cache_stack(backend.clone()).await;

    let error = stack
        .stat(stat_with(&missing, stat_fields(InfoFields::ETAG)), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);

    stack
        .stat(stat_with(&missing, stat_fields(InfoFields::VERSION)), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.stat_options_seen(),
        [stat_fields(backend.stat_fields)]
    );
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn list_backed_stat_serves_opted_in_route_without_backend_stat() {
    // An eligible stat miss on an opted-in route fetches the parent
    // listing (once) and answers from it; a sibling stat and an
    // absent-object stat are then both answered from the cached listing —
    // zero backend stats.
    let file = Url::parse("file:///d/f").unwrap();
    let sibling = Url::parse("file:///d/g").unwrap();
    let backend = ListBackedProbe::new(
        vec![
            object_info(file.clone(), 7),
            object_info(sibling.clone(), 8),
        ],
        true,
    );
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(info.address, file);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);

    stack.stat(stat_request(&sibling), None).await.unwrap();
    assert_eq!(
        backend.lists.load(Ordering::SeqCst),
        1,
        "sibling served from the cached listing"
    );

    let missing = Url::parse("file:///d/missing").unwrap();
    let error = stack.stat(stat_request(&missing), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "NotFound answered from the listing"
    );
}

#[tokio::test]
async fn list_backed_stat_respects_opt_out_and_ineligible_requests() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(vec![object_info(file.clone(), 7)], false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    // Opted out: the direct backend stat path is preserved.
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 0);

    // Even opted in, a flagged stat skips the fresh listing and delegates,
    // filling its own Stat row; a version-selected URL always delegates.
    let backend = ListBackedProbe::new(vec![object_info(file.clone(), 7)], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();
    stack
        .stat(stat_with(&file, stat_fields(InfoFields::all())), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    stack
        .stat(
            Request::new(StatRequest {
                address: Url::parse("file:///d/f?version=2").unwrap(),
                options: StatOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn metadata_cache_serves_a_default_stat_from_a_flagged_row() {
    // A stat requesting all fields fills a row that covers the default stat
    // and is invalidated by a write.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(Vec::new(), false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .stat(stat_with(&file, stat_fields(InfoFields::all())), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stat_options_seen()[0].fields, InfoFields::all());
    stack.stat(stat_request(&file), None).await.unwrap();
    stack
        .stat(stat_with(&file, stat_fields(InfoFields::all())), None)
        .await
        .unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the row must serve both the default stat and the stat requesting all fields"
    );

    stack
        .write(
            Request::new(WriteRequest {
                address: file.clone(),
                body: Body::Bytes(b"x".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "the write must invalidate the flagged row like any other"
    );
}

#[tokio::test]
async fn all_fields_stat_covers_checksum_subsets_under_each_pin_flag() {
    let file = Url::parse("file:///d/f").unwrap();
    for (backend, digest) in [
        (ListBackedProbe::new(Vec::new(), false), Some([1, 2, 3, 4])),
        (
            ListBackedProbe::with_checkpoint_facts(Vec::new(), false),
            None,
        ),
    ] {
        let stack = metadata_cache_stack(backend.clone()).await;
        for (pin, expected_calls) in [(false, 1), (true, 2)] {
            for fields in [InfoFields::all(), InfoFields::CHECKSUMS, InfoFields::SIZE] {
                let options = StatOptions {
                    fields,
                    versioned_address: pin,
                };
                let info = stack.stat(stat_with(&file, options), None).await.unwrap();
                assert_eq!(
                    info.checksums.get(&ChecksumAlgorithm::crc32c()),
                    digest.as_ref().map(|bytes| bytes.as_slice())
                );
                assert_eq!(info.versioned_address, pin.then(|| probe_pin(&file)));
                assert_eq!(backend.stats.load(Ordering::SeqCst), expected_calls);
            }
        }
    }
}

#[tokio::test]
async fn widening_a_cached_stat_retains_readable_checksums() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(Vec::new(), false);
    let stack = metadata_cache_stack(backend.clone()).await;
    for fields in [
        InfoFields::CHECKSUMS,
        InfoFields::PERMISSIONS,
        InfoFields::CHECKSUMS,
    ] {
        let info = stack
            .stat(stat_with(&file, stat_fields(fields)), None)
            .await
            .unwrap();
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::crc32c()),
            Some([1, 2, 3, 4].as_slice())
        );
        if fields == InfoFields::PERMISSIONS {
            assert_eq!(info.effective_permissions, Some(EffectivePermissions::READ));
        }
    }
    assert_eq!(
        backend.stat_options_seen(),
        [
            stat_fields(InfoFields::CHECKSUMS),
            stat_fields(InfoFields::PERMISSIONS | InfoFields::CHECKSUMS),
        ]
    );
}

#[tokio::test]
async fn widening_a_cached_stat_does_not_require_checksum_access_for_other_fields() {
    let file = Url::parse("file:///d/f").unwrap();
    for code in [ErrorCode::PermissionDenied, ErrorCode::Unsupported] {
        let backend = Arc::new(ListBackedProbe {
            stat_fields: InfoFields::SIZE,
            ..ListBackedProbe::base(Vec::new(), false)
        });
        let stack = metadata_cache_stack(backend.clone()).await;
        let initial = InfoFields::CHECKSUMS | InfoFields::VERSION;
        let info = stack
            .stat(stat_with(&file, stat_fields(initial)), None)
            .await
            .unwrap();
        assert_eq!(
            info.checksums.get(&ChecksumAlgorithm::crc32c()),
            Some([1, 2, 3, 4].as_slice())
        );

        *backend.field_error.lock().unwrap() = Some((InfoFields::CHECKSUMS, code));
        let info = stack
            .stat(stat_with(&file, stat_fields(InfoFields::PERMISSIONS)), None)
            .await
            .unwrap();
        assert_eq!(info.effective_permissions, Some(EffectivePermissions::READ));
        assert!(info.checksums.is_empty());

        for fields in [InfoFields::CHECKSUMS, InfoFields::all()] {
            let error = stack
                .stat(stat_with(&file, stat_fields(fields)), None)
                .await
                .unwrap_err();
            assert_eq!(error.code(), code);
        }
        let required = InfoFields::SIZE | InfoFields::PERMISSIONS;
        assert_eq!(
            backend.stat_options_seen(),
            [
                stat_fields(InfoFields::SIZE | initial),
                stat_fields(required | initial),
                stat_fields(required),
                stat_fields(required | InfoFields::CHECKSUMS),
                stat_fields(InfoFields::SIZE | InfoFields::CHECKSUMS),
                stat_fields(InfoFields::all()),
            ]
        );
    }
}

#[tokio::test]
async fn size_stat_succeeds_after_user_metadata_access_is_revoked() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(Vec::new(), false);
    let stack = metadata_cache_stack(backend.clone()).await;
    let metadata = InfoFields::USER_METADATA;
    let size = InfoFields::SIZE;
    let info = stack
        .stat(stat_with(&file, stat_fields(metadata)), None)
        .await
        .unwrap();
    assert_eq!(info.user_metadata.unwrap()["tag"], "blue");

    *backend.field_error.lock().unwrap() = Some((metadata, ErrorCode::PermissionDenied));
    for _ in 0..2 {
        let info = stack
            .stat(stat_with(&file, stat_fields(size)), None)
            .await
            .unwrap();
        assert_eq!(info.size, Some(7));
        assert!(info.user_metadata.is_none());
    }

    let error = stack
        .stat(stat_with(&file, stat_fields(metadata)), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::PermissionDenied);
    assert_eq!(
        backend.stat_options_seen(),
        [
            stat_fields(metadata),
            stat_fields(size | metadata),
            stat_fields(size),
            stat_fields(size | metadata),
            stat_fields(metadata),
        ]
    );
}

#[tokio::test]
async fn a_pinned_stat_never_answers_a_head_stat_even_when_all_fields_are_requested() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::with_checkpoint_facts(vec![], false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = object_info(file.clone(), 7);
    let checkpoint = stack.stat(stat_with(&file, pinned()), None).await.unwrap();
    assert_eq!(checkpoint, checkpoint_facts(info.clone()));

    let head = head_facts(info);
    assert_eq!(stack.stat(stat_request(&file), None).await.unwrap(), head);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
    assert_eq!(backend.stat_options_seen()[1], StatOptions::default());

    let full = stack
        .stat(stat_with(&file, stat_fields(InfoFields::all())), None)
        .await
        .unwrap();
    assert_eq!(full, head);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 3);
    assert_eq!(
        backend.stat_options_seen()[2],
        stat_fields(InfoFields::all())
    );
}

#[tokio::test]
async fn alternating_flagged_and_unflagged_stats_each_hit_after_one_backend_call() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::with_checkpoint_facts(vec![], false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = object_info(file.clone(), 7);
    let checkpoint = checkpoint_facts(info.clone());
    let head = head_facts(info);
    for (options, expected) in [
        (pinned(), &checkpoint),
        (StatOptions::default(), &head),
        (pinned(), &checkpoint),
        (StatOptions::default(), &head),
        (pinned(), &checkpoint),
    ] {
        let answer = stack.stat(stat_with(&file, options), None).await.unwrap();
        assert_eq!(&answer, expected);
    }
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
    assert_eq!(
        backend.stat_options_seen(),
        [pinned(), StatOptions::default()]
    );
}

#[tokio::test]
async fn metadata_cache_refetches_a_narrower_row_under_the_union() {
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::with_checkpoint_facts(Vec::new(), false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let full_pinned = StatOptions {
        fields: InfoFields::all(),
        versioned_address: true,
    };
    let item = object_info(file.clone(), 7);
    let head = head_facts(item.clone());
    let checkpoint = checkpoint_facts(item);
    for (options, expected, backend_calls) in [
        (StatOptions::default(), &head, 1),
        (stat_fields(InfoFields::all()), &head, 2),
        (StatOptions::default(), &head, 2),
        (stat_fields(InfoFields::all()), &head, 2),
        (pinned(), &checkpoint, 3),
        (pinned(), &checkpoint, 3),
        (full_pinned.clone(), &checkpoint, 4),
        (StatOptions::default(), &head, 4),
        (stat_fields(InfoFields::all()), &head, 4),
        (pinned(), &checkpoint, 4),
        (full_pinned.clone(), &checkpoint, 4),
    ] {
        let info = stack.stat(stat_with(&file, options), None).await.unwrap();
        assert_eq!(&info, expected);
        assert_eq!(backend.stats.load(Ordering::SeqCst), backend_calls);
    }
    assert_eq!(
        backend.stat_options_seen(),
        [
            StatOptions::default(),
            stat_fields(InfoFields::all()),
            pinned(),
            full_pinned
        ]
    );
}

#[tokio::test]
async fn list_backed_stat_flagged_stat_never_fetches_a_listing_of_its_own() {
    let f = Url::parse("file:///d/f").unwrap();
    let g = Url::parse("file:///d/g").unwrap();
    let backend = ListBackedProbe::new(
        vec![object_info(f.clone(), 7), object_info(g.clone(), 7)],
        true,
    );
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = stack.stat(stat_with(&f, pinned()), None).await.unwrap();
    assert_eq!(backend.lists.load(Ordering::SeqCst), 0);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert!(backend.stat_options_seen()[0].versioned_address);
    assert_eq!(info.versioned_address, Some(probe_pin(&f)));

    let head = stack.stat(stat_request(&f), None).await.unwrap();
    assert_eq!(head.versioned_address, None);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    let sibling = stack.stat(stat_request(&g), None).await.unwrap();
    assert_eq!(sibling.address, g);
    let pinned_again = stack.stat(stat_with(&f, pinned()), None).await.unwrap();
    assert_eq!(pinned_again, info);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_flagged_listing_never_answers_an_unflagged_stat() {
    let f = Url::parse("file:///d/f").unwrap();
    let item = object_info(f.clone(), 7);
    // Without flag-specific keys both cases return etag "checkpoint" after one listing.
    for invalidate_child in [false, true] {
        let backend = ListBackedProbe::with_checkpoint_facts(vec![item.clone()], true);
        let cache = Arc::new(MetadataCache::new(&MetadataCacheConfig::default()));
        let stack = build_stack(
            METADATA_CACHE_KIND,
            Arc::new(MetadataCacheWrapperFactory::with_cache(cache.clone())),
            backend.clone(),
            LayerConfig::new(),
        )
        .await
        .unwrap();

        let listed = list_request_items(
            &stack,
            Request::new(ListRequest {
                prefix: Url::parse("file:///d/").unwrap(),
                options: ListOptions {
                    versioned_address: true,
                    ..ListOptions::default()
                },
            }),
        )
        .await;
        assert_eq!(listed, [checkpoint_facts(item.clone())]);
        assert_eq!(backend.lists.load(Ordering::SeqCst), 1);

        if invalidate_child {
            // Leave the cached parent listing available for the list-backed probe.
            cache.invalidate_address(&f);
        }
        let info = stack.stat(stat_request(&f), None).await.unwrap();
        assert_eq!(
            info,
            head_facts(item.clone()),
            "invalidate_child={invalidate_child}"
        );
        assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
        assert_eq!(backend.lists.load(Ordering::SeqCst), 2);
        assert_eq!(backend.list_options_seen()[1], ListOptions::default());
    }
}

#[tokio::test]
async fn list_backed_stat_answers_a_flagged_stat_only_from_a_covering_listing() {
    let f = Url::parse("file:///d/f").unwrap();
    let missing = Url::parse("file:///d/missing").unwrap();
    let parent = Url::parse("file:///d/").unwrap();

    // A listing fetched under the flag covers a flagged stat and answers it
    // authoritatively, `NotFound` included.
    let backend = ListBackedProbe::new(vec![object_info(f.clone(), 7)], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();
    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: parent.clone(),
            options: ListOptions {
                versioned_address: true,
                ..ListOptions::default()
            },
        }),
    )
    .await;
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    let error = stack
        .stat(stat_with(&missing, pinned()), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "the flagged listing answers the flagged stat"
    );

    // A default listing does not cover a flagged stat, and a flagged stat
    // buys no listing of its own: the backend stat answers.
    let backend = ListBackedProbe::new(vec![object_info(f.clone(), 7)], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();
    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: parent.clone(),
            options: ListOptions::default(),
        }),
    )
    .await;
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    stack
        .stat(stat_with(&missing, pinned()), None)
        .await
        .expect("the backend stat answers a flagged stat the listing does not cover");
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.lists.load(Ordering::SeqCst),
        1,
        "a flagged stat never triggers a fresh probe listing"
    );
}

#[tokio::test]
async fn list_fills_per_item_rows_under_the_listing_flags() {
    // This route declares no listing fields, even when the caller requests them all.
    // A pinned listing still serves a pinned stat requesting no fields.
    let f = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(vec![object_info(f.clone(), 7)], false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: Url::parse("file:///d/").unwrap(),
            options: ListOptions {
                fields: InfoFields::all(),
                ..ListOptions::default()
            },
        }),
    )
    .await;
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(backend.list_options_seen()[0].fields, InfoFields::all());

    stack
        .stat(stat_with(&f, stat_fields(InfoFields::all())), None)
        .await
        .unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the entry lacks requested fields, so the stat reaches the backend"
    );
    assert_eq!(backend.stat_options_seen()[0].fields, InfoFields::all());

    list_request_items(
        &stack,
        Request::new(ListRequest {
            prefix: Url::parse("file:///d/").unwrap(),
            options: ListOptions {
                versioned_address: true,
                ..ListOptions::default()
            },
        }),
    )
    .await;
    assert_eq!(backend.lists.load(Ordering::SeqCst), 2);
    stack.stat(stat_with(&f, pinned()), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the item row of a listing asked for the pin serves a pinned stat"
    );

    stack
        .stat(stat_with(&f, stat_fields(InfoFields::all())), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    let full_pinned = StatOptions {
        fields: InfoFields::all(),
        versioned_address: true,
    };
    stack
        .stat(stat_with(&f, full_pinned.clone()), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 2);
    assert_eq!(backend.stat_options_seen()[1], full_pinned);
}

#[tokio::test]
async fn a_cached_answer_keeps_the_row_pin_and_takes_the_caller_address() {
    // On a hit only `address` is rewritten to the caller's spelling; the pin
    // is the row's own answer and comes back unchanged.
    let alice = Url::parse("s3://alice@bucket/x").unwrap();
    let backend = ListBackedProbe::rooted("s3://bucket/", Vec::new(), false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let first = stack.stat(stat_with(&alice, pinned()), None).await.unwrap();
    let second = stack.stat(stat_with(&alice, pinned()), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
    assert_eq!(first.address, alice);
    assert_eq!(second.address, alice);
    assert_eq!(first.versioned_address, Some(probe_pin(&alice)));
    assert_eq!(second.versioned_address, first.versioned_address);
}

#[tokio::test]
async fn list_backed_stat_refetches_after_mutation_invalidates_listing() {
    // The cached listing and mutation invalidation interact predictably: a
    // write drops the parent listing, so the next stat re-fetches it instead
    // of serving stale entries.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(vec![object_info(file.clone(), 7)], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);

    stack
        .write(
            Request::new(WriteRequest {
                address: file.clone(),
                body: Body::Bytes(b"x".to_vec()),
                options: WriteOptions::default(),
            }),
            None,
        )
        .await
        .unwrap();
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.lists.load(Ordering::SeqCst),
        2,
        "the write invalidated the parent listing; the stat re-fetches it"
    );
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
}

fn stat_request_as(address: &Url, principal: &str) -> Request<StatRequest> {
    let mut request = stat_request(address);
    request
        .extensions
        .insert(ext::PRINCIPAL_ID.to_string(), principal.as_bytes().to_vec());
    request
}

fn with_resolved_oauth_credential<T>(mut request: Request<T>) -> Request<T> {
    ext::insert_resolved_oauth_credential(
        &mut request.extensions,
        &ext::ResolvedOAuthCredentialRef {
            backend_kind: "http".into(),
            keyring_handle: "oauth/test".into(),
        },
    )
    .unwrap();
    request
}

#[tokio::test]
async fn credentialed_stat_bypasses_lookup_and_fill_across_revocation() {
    let cached_before_auth = Url::parse("https://origin.example/cached-before-auth").unwrap();
    let revoked = Url::parse("https://origin.example/revoked").unwrap();
    let backend = CacheProbe::new(b"privileged", Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    // Prime ordinary metadata for this principal, then make the origin reject
    // requests. A credentialed stat must bypass that existing cache entry.
    stack
        .stat(stat_request_as(&cached_before_auth, "alice"), None)
        .await
        .unwrap();
    backend.set_stat_error(Some(ErrorCode::AuthRequired));
    let error = stack
        .stat(
            with_resolved_oauth_credential(stat_request_as(&cached_before_auth, "alice")),
            None,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::AuthRequired);
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "a credentialed stat must not reuse ordinary metadata for the same principal"
    );

    // Restore the origin and issue a successful authenticated stat at a fresh
    // address. Removing the resolved-credential reference models deletion of
    // the principal's durable provider row: the next request must reach the
    // now-revoking origin instead of receiving the privileged ObjectInfo.
    backend.set_stat_error(None);
    stack
        .stat(
            with_resolved_oauth_credential(stat_request_as(&revoked, "alice")),
            None,
        )
        .await
        .unwrap();
    backend.set_stat_error(Some(ErrorCode::AuthRequired));
    let error = stack
        .stat(stat_request_as(&revoked, "alice"), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::AuthRequired);
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        4,
        "a successful credentialed stat must not fill metadata that survives credential deletion"
    );
}

#[tokio::test]
async fn credentialed_list_does_not_seed_privileged_stat_entries() {
    let file = Url::parse("https://origin.example/d/private").unwrap();
    let backend = CacheProbe::new(b"privileged", vec![object_info(file.clone(), 10)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let mut list = list_request("https://origin.example/d/");
    list.extensions.insert(ext::PRINCIPAL_ID, b"alice".to_vec());
    list_request_items(&stack, with_resolved_oauth_credential(list)).await;
    backend.set_stat_error(Some(ErrorCode::AuthRequired));

    let error = stack
        .stat(stat_request_as(&file, "alice"), None)
        .await
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::AuthRequired);
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "credentialed list results must not seed reusable per-file Stat entries"
    );
}

#[tokio::test]
async fn metadata_cache_scopes_stat_entries_by_principal() {
    // Cached metadata is scoped by the request principal — one
    // principal's entries are never served to another, and an anonymous
    // request (no extension) has its own scope.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    // alice fills her scope; her second stat hits.
    stack
        .stat(stat_request_as(&file, "alice"), None)
        .await
        .unwrap();
    stack
        .stat(stat_request_as(&file, "alice"), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    // bob's stat must not observe alice's entry.
    stack
        .stat(stat_request_as(&file, "bob"), None)
        .await
        .unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "a second principal must not be served another principal's cache"
    );

    // Anonymous (no extension) is its own scope, colliding with neither.
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn metadata_cache_scopes_list_fills_by_principal() {
    // A list issued by one principal fills per-file Stat entries in that
    // principal's scope only.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let mut list = list_request("file:///d/");
    list.extensions
        .insert(ext::PRINCIPAL_ID.to_string(), b"alice".to_vec());
    list_request_items(&stack, list).await;

    // alice's stat hits the list-filled entry; bob's does not.
    stack
        .stat(stat_request_as(&file, "alice"), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 0);
    stack
        .stat(stat_request_as(&file, "bob"), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn metadata_cache_mutation_invalidates_across_principals() {
    // Invalidation is address-wide — the safe direction: any principal's
    // mutation drops every principal's entries for the address.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack
        .stat(stat_request_as(&file, "alice"), None)
        .await
        .unwrap();
    assert_eq!(backend.stats.load(Ordering::SeqCst), 1);

    // bob writes; alice's cached entry must not survive.
    let mut write = Request::new(WriteRequest {
        address: file.clone(),
        body: Body::Bytes(b"x".to_vec()),
        options: WriteOptions::default(),
    });
    write
        .extensions
        .insert(ext::PRINCIPAL_ID.to_string(), b"bob".to_vec());
    stack.write(write, None).await.unwrap();

    stack
        .stat(stat_request_as(&file, "alice"), None)
        .await
        .unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "another principal's mutation must invalidate alice's entry"
    );
}

#[tokio::test]
async fn list_backed_stat_never_answers_from_an_incomplete_listing() {
    // A listing that fails before it ends proves nothing about the directory:
    // neither a present nor an absent item may be answered from it, and no
    // List row is stored, so every stat falls through to the backend.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::interrupted(vec![object_info(file.clone(), 7)], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "an incomplete listing must not answer a present item"
    );

    let missing = Url::parse("file:///d/zz").unwrap();
    stack.stat(stat_request(&missing), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "an incomplete listing must not answer NotFound authoritatively"
    );
    assert!(
        backend.lists.load(Ordering::SeqCst) >= 1,
        "the wrapper attempted the parent listing"
    );
}

#[tokio::test]
async fn list_backed_stat_delegates_directory_form_addresses() {
    // Directory-form stats are never list-backed (the RFC's eligibility
    // rule): even with the parent listing cached, a directory stat delegates
    // to the backend rather than risking a spurious NotFound from
    // backend-dependent subdirectory address spellings.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = ListBackedProbe::new(vec![object_info(file.clone(), 7)], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    // Prime the parent listing.
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);

    let dir = Url::parse("file:///d/sub/").unwrap();
    stack.stat(stat_request(&dir), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "a directory-form stat must delegate to the backend"
    );
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn metadata_cache_distinct_non_utf8_principals_get_distinct_scopes() {
    // Two different non-UTF-8 principal ids must not collapse into one cache
    // scope (lossy decoding would map both to U+FFFD): the second principal's
    // stat delegates instead of hitting the first's entry.
    let file = Url::parse("file:///d/f").unwrap();
    let backend = CacheProbe::new(b"content", Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let stat_as_bytes = |principal: &[u8]| {
        let mut request = stat_request(&file);
        request
            .extensions
            .insert(ext::PRINCIPAL_ID.to_string(), principal.to_vec());
        request
    };

    stack
        .stat(stat_as_bytes(&[0xff, 0x01]), None)
        .await
        .unwrap();
    stack
        .stat(stat_as_bytes(&[0xff, 0x01]), None)
        .await
        .unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the same malformed principal reuses its own scope"
    );

    stack
        .stat(stat_as_bytes(&[0xfe, 0x01]), None)
        .await
        .unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "a different malformed principal must not share the first's scope"
    );
}

/// Delegates `stat`/`list`/`write` to a [`CacheProbe`] and answers
/// `watch_directory` with a scripted event sequence — lets a test deliver a
/// directory delete or a `Lapsed` marker and observe the wrapper's
/// invalidation.
struct ScriptedWatchProbe {
    inner: Arc<CacheProbe>,
    events: std::sync::Mutex<Vec<ovstorage::ChangeEvent>>,
}

impl ScriptedWatchProbe {
    fn new(inner: Arc<CacheProbe>, events: Vec<ovstorage::ChangeEvent>) -> Arc<Self> {
        Arc::new(Self {
            inner,
            events: std::sync::Mutex::new(events),
        })
    }
}

#[async_trait::async_trait]
impl Layer for ScriptedWatchProbe {
    fn name(&self) -> &str {
        "backend"
    }

    fn descriptor(&self) -> ovstorage::LayerKindDescriptor {
        self.inner.descriptor()
    }

    async fn root_info_for(
        &self,
        url: &Url,
        cx: &ovstorage::Extensions,
        cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ovstorage::RootInfo> {
        self.inner.root_info_for(url, cx, cancel).await
    }

    async fn stat(
        &self,
        request: Request<StatRequest>,
        cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ovstorage::ObjectInfo> {
        self.inner.stat(request, cancel).await
    }

    async fn list_stream(
        &self,
        request: Request<ListRequest>,
        cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ovstorage::ListStream> {
        self.inner.list_stream(request, cancel).await
    }

    async fn watch_directory(
        &self,
        _request: Request<WatchDirectoryRequest>,
        _cancel: Option<ovstorage::CancellationToken>,
    ) -> ovstorage::Result<ovstorage::ChangeStream> {
        let events = std::mem::take(&mut *self.events.lock().unwrap());
        Ok(ovstorage::ChangeStream::from_iter(
            events.into_iter().map(Ok),
        ))
    }
}

fn deleted_directory_event(address: &Url) -> ovstorage::ChangeEvent {
    ovstorage::ChangeEvent::Object {
        address: address.clone(),
        kind: ovstorage::ChangeKind::Deleted,
        etag: None,
        version: None,
        size: None,
        mtime: None,
        at: std::time::SystemTime::now(),
    }
}

async fn open_watch(stack: &Stack, prefix: &str) -> ovstorage::ChangeStream {
    stack
        .watch_directory(
            Request::new(WatchDirectoryRequest {
                prefix: Url::parse(prefix).unwrap(),
                options: WatchDirectoryOptions::default(),
            }),
            None,
        )
        .await
        .unwrap()
}

#[tokio::test]
async fn watch_deleted_directory_invalidates_child_entries() {
    // A watched directory delete must take the cached entries of its
    // CHILDREN with it — address + parent-list invalidation alone leaves a
    // child's list-filled Stat entry serving stale metadata.
    let dir = Url::parse("file:///d/sub/").unwrap();
    let file = Url::parse("file:///d/sub/f").unwrap();
    let inner = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let backend = ScriptedWatchProbe::new(inner.clone(), vec![deleted_directory_event(&dir)]);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend,
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let mut events = open_watch(&stack, "file:///d/").await;
    list_request_items(&stack, list_request("file:///d/sub/")).await;
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        inner.stats.load(Ordering::SeqCst),
        0,
        "primed from the listing"
    );

    assert!(matches!(
        events.next().unwrap().unwrap(),
        ovstorage::ChangeEvent::Object {
            address,
            kind: ovstorage::ChangeKind::Deleted,
            ..
        } if address == dir
    ));

    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        inner.stats.load(Ordering::SeqCst),
        1,
        "the deleted directory's child entry must not survive the watch event"
    );
}

#[tokio::test]
async fn watch_lapsed_invalidates_the_watched_subtree() {
    // `Lapsed` means events were lost — anything cached under the
    // watched prefix may be stale and must be dropped.
    let file = Url::parse("file:///d/f").unwrap();
    let inner = CacheProbe::new(b"content", vec![object_info(file.clone(), 7)]);
    let backend = ScriptedWatchProbe::new(
        inner.clone(),
        vec![ovstorage::ChangeEvent::Lapsed { since: None }],
    );
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend,
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let mut events = open_watch(&stack, "file:///d/").await;
    list_request_items(&stack, list_request("file:///d/")).await;
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(inner.stats.load(Ordering::SeqCst), 0);

    assert!(matches!(
        events.next().unwrap().unwrap(),
        ovstorage::ChangeEvent::Lapsed { since: None }
    ));
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        inner.stats.load(Ordering::SeqCst),
        1,
        "a lapsed watch must drop the watched subtree's cached entries"
    );
}

#[tokio::test]
async fn watch_open_observes_changes_pending_on_another_caller_stream() {
    let file = Url::parse("file:///d/f").unwrap();
    let inner = CacheProbe::new(b"content", Vec::new());
    let lapsed = ovstorage::ChangeEvent::Lapsed { since: None };
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        ScriptedWatchProbe::new(inner.clone(), vec![lapsed.clone()]),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let mut first = open_watch(&stack, "file:///d/").await;
    let stat = || stack.stat(stat_request(&file), None);
    assert_eq!(stat().await.unwrap().etag.as_deref(), Some("v1"));
    inner.bump_version();
    assert_eq!(stat().await.unwrap().etag.as_deref(), Some("v1"));
    assert_eq!(inner.stats.load(Ordering::SeqCst), 1);

    let _second = open_watch(&stack, "file:///d/").await;
    assert_eq!(stat().await.unwrap().etag.as_deref(), Some("v2"));
    assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
    assert_eq!(first.next().unwrap().unwrap(), lapsed);
}

#[tokio::test]
async fn metadata_cache_empty_watch_end_sweeps_only_watched_subtree() {
    let inside = Url::parse("file:///d/inside").unwrap();
    let outside = Url::parse("file:///other/outside").unwrap();
    let inner = CacheProbe::new(b"content", Vec::new());
    let backend = ScriptedWatchProbe::new(inner.clone(), Vec::new());
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend,
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let mut events = open_watch(&stack, "file:///d/").await;

    for _ in 0..2 {
        stack.stat(stat_request(&inside), None).await.unwrap();
        stack.stat(stat_request(&outside), None).await.unwrap();
        assert_eq!(inner.stats.load(Ordering::SeqCst), 2);
    }
    assert!(events.next().is_none());

    stack.stat(stat_request(&inside), None).await.unwrap();
    assert_eq!(
        inner.stats.load(Ordering::SeqCst),
        3,
        "an empty-ended watch must sweep the watched metadata subtree"
    );
    stack.stat(stat_request(&outside), None).await.unwrap();
    assert_eq!(
        inner.stats.load(Ordering::SeqCst),
        3,
        "the terminal sweep must not clear unrelated metadata"
    );
}

#[tokio::test]
async fn list_backed_stat_delegates_for_a_slashless_directory_entry() {
    // The directory-form guard in `stat_from_parent_list` tests the REQUEST
    // SPELLING, so a directory whose listed address carries no trailing slash
    // slips past it and reaches `find_in_page`. What that finds is a
    // directory-like entry at the same node, which is not something a listing
    // page can answer a `stat` with — so the cache delegates. Matching
    // `ObjectKind::File` alone turned the miss into an authoritative
    // `NotFound` for a directory the very same listing reported, without ever
    // consulting the backend. The file backend emits slashless directory
    // addresses (`Url::from_file_path` never appends a separator), so that was
    // reachable in ordinary use.
    //
    // `opted_in` is false so the wrapper cannot fetch a listing of its own:
    // the only thing that can answer here is the page the caller's own `list`
    // cached, which is exactly the reported scenario.
    let file = Url::parse("file:///d/f").unwrap();
    let dir = Url::parse("file:///d/docs").unwrap();
    let mut dir_entry = object_info(dir.clone(), 0);
    dir_entry.kind = ovstorage::ObjectKind::Directory;
    dir_entry.size = None;

    let backend = ListBackedProbe::new(vec![object_info(file.clone(), 7), dir_entry], false);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    // A plain caller-issued listing of the parent, as a browser would do.
    list_request_items(&stack, list_request("file:///d/")).await;
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);

    stack
        .stat(stat_request(&dir), None)
        .await
        .expect("a directory the listing reported must not come back NotFound");
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        1,
        "the slashless spelling delegates to the backend"
    );

    // The other spelling of the same node takes the documented directory-form
    // path and delegates too, so both spellings agree.
    let dir_slash = Url::parse("file:///d/docs/").unwrap();
    stack.stat(stat_request(&dir_slash), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "the slash spelling delegates to the backend"
    );

    // The page still answers for a file, from cache, without a backend stat.
    stack.stat(stat_request(&file), None).await.unwrap();
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        2,
        "a File entry in a complete page still answers the stat from cache"
    );
}

/// A caller's credentials are not part of what an address names, so they must
/// not decide whether the cache can see the entry the listing reported.
///
/// Routing, `node_key`, the policy matcher and the cache key itself all treat
/// userinfo as irrelevant to identity, and a plugin synthesizes its listing
/// entries from the configured root — which carries none. A `File` match on
/// full `Url` equality is the one comparison that disagrees with all of them:
/// `stat s3://caller@bucket/key` routes, lists, misses its own entry, and a
/// complete page turns that miss into an authoritative `NotFound` without
/// consulting the backend.
///
/// The trailing slash stays load-bearing on this arm: `docs` and `docs/` may be
/// two objects on a flat store, so the comparison drops userinfo and nothing
/// else.
#[tokio::test]
async fn list_backed_stat_ignores_caller_credentials_when_matching_an_entry() {
    let entry = Url::parse("s3://bucket/key").unwrap();
    let with_credentials = Url::parse("s3://caller@bucket/key").unwrap();
    let mut listed = object_info(entry.clone(), 7);
    listed.versioned_address = Some(probe_pin(&entry));
    let backend = ListBackedProbe::rooted("s3://bucket/", vec![listed], true);
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();

    let info = stack
        .stat(stat_request(&with_credentials), None)
        .await
        .expect("a credential-bearing address must find its own listing entry");
    assert_eq!(
        info.size,
        Some(7),
        "the answer must come from the listing entry, not a synthesized one"
    );
    assert_eq!(
        info.address, with_credentials,
        "the answer is addressed as the caller asked"
    );
    assert_eq!(
        info.versioned_address,
        Some(probe_pin(&entry)),
        "only the address is restored to the caller's spelling; the pin is the entry's own"
    );
    assert_eq!(backend.lists.load(Ordering::SeqCst), 1);
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "answered from the listing"
    );

    // The good input's mirror: an address that genuinely is not in a complete
    // page is still an authoritative NotFound, so the widened comparison did
    // not turn the whole arm off.
    let missing = Url::parse("s3://caller@bucket/absent").unwrap();
    let error = stack.stat(stat_request(&missing), None).await.unwrap_err();
    assert_eq!(error.code(), ErrorCode::NotFound);

    // And the trailing slash still distinguishes two objects on a flat store,
    // which is the half of the comparison that must NOT be widened. The page
    // holds a slash-terminated object; a stat of the slashless name must not be
    // answered with its size and etag. (The mirror — a directory-form stat —
    // never reaches this scan at all: `stat_from_parent_list` delegates every
    // `address::is_directory` request before it.)
    let slashed_entry = Url::parse("s3://bucket/key/").unwrap();
    let backend = ListBackedProbe::rooted(
        "s3://bucket/",
        vec![object_info(slashed_entry.clone(), 7)],
        true,
    );
    let stack = build_stack(
        METADATA_CACHE_KIND,
        Arc::new(MetadataCacheWrapperFactory::default()),
        backend.clone(),
        LayerConfig::new(),
    )
    .await
    .unwrap();
    let error = stack
        .stat(stat_request(&with_credentials), None)
        .await
        .unwrap_err();
    assert_eq!(
        error.code(),
        ErrorCode::NotFound,
        "the trailing slash must stay load-bearing on the File arm"
    );
    assert_eq!(
        backend.stats.load(Ordering::SeqCst),
        0,
        "and the answer is the page's, not the backend's"
    );
}
