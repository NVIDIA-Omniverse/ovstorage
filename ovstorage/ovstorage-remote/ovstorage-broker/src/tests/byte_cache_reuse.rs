// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::path::Path;
use std::sync::Arc;

use super::unique_temp_dir;
use crate::test_utils::ensure_test_plugin_env;

// Declare before cache and broker handles so they drop before the interned
// entry. SQLite must close before the thread-local TempDirs remove its files
// on Windows, including when a test panics.
struct InternedByteCacheGuard<'a>(&'a Path);

impl Drop for InternedByteCacheGuard<'_> {
    fn drop(&mut self) {
        let entry = super::super::byte_cache_intern_map()
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(self.0);
        drop(entry);
    }
}

#[test]
fn process_byte_cache_interns_cache_and_generation_registry() {
    let cache_root = unique_temp_dir();
    let _cache_guard = InternedByteCacheGuard(&cache_root);
    let (first_cache, first_generations) =
        super::super::process_byte_cache(&cache_root, None, false).unwrap();
    let (second_cache, second_generations) =
        super::super::process_byte_cache(&cache_root, None, false).unwrap();

    assert!(Arc::ptr_eq(&first_cache, &second_cache));
    assert!(first_generations.shares_registry_with(&second_generations));
}

#[tokio::test]
async fn broker_rebuild_reuses_byte_cache_and_generation_registry() {
    ensure_test_plugin_env();
    let cache_root = unique_temp_dir();
    let data_root = unique_temp_dir();
    let _cache_guard = InternedByteCacheGuard(&cache_root);
    let config = format!(
        r#"
[listener]
bind = "127.0.0.1:0"
auth = "anonymous"

[ovstorage]
root = "byte_cache"

[ovstorage.layers.byte_cache]
kind = "byte_cache"
inner = "redirect_follower"
cache_root = {cache_root}
partition = "local"

[ovstorage.layers.redirect_follower]
kind = "redirect_follower"
inner = "router"
follow_reads = false

[ovstorage.layers.router]
kind = "router"
children = ["file"]

[ovstorage.layers.file]
kind = "file"

[[ovstorage.connections]]
backend_kind = "file"

[ovstorage.connections.config]
root = {data_root}
"#,
        cache_root = ovstorage::toml_path_literal(&cache_root).unwrap(),
        data_root = ovstorage::toml_path_literal(&data_root).unwrap(),
    );

    assert!(!super::super::byte_cache_is_interned(&cache_root));
    let first = super::super::build_broker_from_config_str(&config)
        .await
        .unwrap();
    assert!(first.health().is_ok());
    assert!(super::super::byte_cache_is_interned(&cache_root));
    let (first_cache, first_generations) =
        super::super::process_byte_cache(&cache_root, None, false).unwrap();

    let second = super::super::build_broker_from_config_str(&config)
        .await
        .unwrap();
    assert!(second.health().is_ok());
    let (second_cache, second_generations) =
        super::super::process_byte_cache(&cache_root, None, false).unwrap();

    assert!(Arc::ptr_eq(&first_cache, &second_cache));
    assert!(first_generations.shares_registry_with(&second_generations));
}

#[test]
fn interned_byte_cache_roots_are_removed_after_thread_exit() {
    for panic_on_exit in [false, true] {
        let (sender, receiver) = std::sync::mpsc::channel();
        let worker = std::thread::Builder::new()
            .name(if panic_on_exit {
                "expected-panic-byte-cache-cleanup".into()
            } else {
                "byte-cache-cleanup".into()
            })
            .spawn(move || {
                let cache_root = unique_temp_dir();
                let _cache_guard = InternedByteCacheGuard(&cache_root);
                let (cache, _generations) =
                    super::super::process_byte_cache(&cache_root, None, false).unwrap();
                let (_second_cache, _second_generations) =
                    super::super::process_byte_cache(&cache_root, None, false).unwrap();
                assert!(
                    ovstorage_cache::CacheConfig::new(&cache_root)
                        .state_dir()
                        .join("index.sqlite")
                        .is_file()
                );
                sender
                    .send((cache_root.clone(), Arc::downgrade(&cache)))
                    .unwrap();
                if panic_on_exit {
                    panic!("exercise interned byte-cache cleanup during unwind");
                }
            })
            .expect("spawn byte-cache cleanup thread");
        assert_eq!(worker.join().is_err(), panic_on_exit);
        let (cache_root, cache) = receiver.recv().unwrap();
        assert!(!super::super::byte_cache_is_interned(&cache_root));
        // Unix permits unlinking an open database, so also check handle release.
        assert!(
            cache.upgrade().is_none(),
            "cache handles survived thread exit"
        );
        assert!(
            !cache_root.exists(),
            "test root survived: {}",
            cache_root.display()
        );
    }
}

#[tokio::test]
async fn a_byte_cache_state_root_is_refused_with_where_the_index_lives() {
    // The broker refuses a separate state directory before opening the store.
    ensure_test_plugin_env();
    let cache_root = unique_temp_dir();
    let state_root = unique_temp_dir();
    let config = format!(
        r#"
[listener]
bind = "127.0.0.1:0"
auth = "anonymous"

[ovstorage]
root = "byte_cache"

[ovstorage.layers.byte_cache]
kind = "byte_cache"
inner = "file"
cache_root = {cache_root}
state_root = {state_root}

[ovstorage.layers.file]
kind = "file"
"#,
        cache_root = ovstorage::toml_path_literal(&cache_root).unwrap(),
        state_root = ovstorage::toml_path_literal(&state_root).unwrap(),
    );

    let error = match super::super::build_broker_from_config_str(&config).await {
        Ok(_) => panic!("a byte_cache `state_root` must be refused"),
        Err(error) => error,
    };
    assert_eq!(error.code(), ovstorage::ErrorCode::InvalidArgument);
    let state_dir = ovstorage_cache::CacheConfig::new(&cache_root).state_dir();
    assert!(
        error.message().contains("is not carried over")
            && error.message().contains(&state_dir.display().to_string()),
        "the refusal names the store index: {}",
        error.message()
    );
    assert!(!super::super::byte_cache_is_interned(&cache_root));
    assert!(
        std::fs::read_dir(&cache_root).unwrap().next().is_none(),
        "a refused config must open no cache"
    );
}

/// The broker's own open of its shared byte cache refuses a `cache_root` on a
/// network filesystem by default, and opens it when the layer sets
/// `allow_network_filesystem = true`.
#[tokio::test]
async fn broker_refuses_a_network_cache_root_unless_the_layer_allows_it() {
    ensure_test_plugin_env();
    let cache_root = unique_temp_dir();
    let data_root = unique_temp_dir();
    let _cache_guard = InternedByteCacheGuard(&cache_root);
    let _network = ovstorage_cache::treat_as_network_filesystem(&cache_root);
    let config = |allow: &str| {
        format!(
            r#"
[listener]
bind = "127.0.0.1:0"
auth = "anonymous"

[ovstorage]
root = "byte_cache"

[ovstorage.layers.byte_cache]
kind = "byte_cache"
inner = "router"
cache_root = {cache_root}
{allow}

[ovstorage.layers.router]
kind = "router"
children = ["file"]

[ovstorage.layers.file]
kind = "file"

[[ovstorage.connections]]
backend_kind = "file"

[ovstorage.connections.config]
root = {data_root}
"#,
            cache_root = ovstorage::toml_path_literal(&cache_root).unwrap(),
            data_root = ovstorage::toml_path_literal(&data_root).unwrap(),
        )
    };

    let refused = match super::super::build_broker_from_config_str(&config("")).await {
        Ok(_) => panic!("the broker must refuse a network cache_root by default"),
        Err(error) => error,
    };
    assert_eq!(
        refused.code(),
        ovstorage::ErrorCode::NetworkFilesystemRefused,
        "{refused:?}"
    );
    assert!(!super::super::byte_cache_is_interned(&cache_root));

    let broker = super::super::build_broker_from_config_str(&config(&format!(
        "{} = true",
        ovstorage_cache::ALLOW_NETWORK_FILESYSTEM_KEY
    )))
    .await
    .expect("`allow_network_filesystem = true` lets the broker open the root");
    assert!(broker.health().is_ok());
    assert!(super::super::byte_cache_is_interned(&cache_root));
}

#[test]
fn broker_cache_defaults_when_the_layer_names_no_max_bytes() {
    for max in [None, Some(7)] {
        let root = unique_temp_dir();
        let _guard = InternedByteCacheGuard(&root);
        let ((cache, _), events) = ovstorage_test_log::capture(|| {
            super::super::process_byte_cache(&root, max, false).unwrap()
        });
        assert_eq!(
            cache.status().unwrap().max_bytes,
            Some(max.unwrap_or(53_687_091_200))
        );
        let event = events
            .iter()
            .find(|e| e.message() == Some("cache opened"))
            .unwrap();
        assert_eq!(
            event.field("max_bytes_defaulted"),
            Some(if max.is_none() { "true" } else { "false" })
        );
    }
}
#[test]
fn broker_declares_its_application_record() {
    let root = unique_temp_dir();
    let _guard = InternedByteCacheGuard(&root);
    let _cache = super::super::process_byte_cache(&root, None, false).unwrap();
    let apps = ovstorage_cache::CacheConfig::new(&root)
        .store_dir()
        .join("apps");
    let mut entries = apps.read_dir().unwrap();
    let path = entries.next().unwrap().unwrap().path();
    assert!(entries.next().is_none());
    assert!(std::fs::read_to_string(path).unwrap().starts_with(concat!(
        "name: ovstorage-broker\nversion: ",
        env!("CARGO_PKG_VERSION"),
        "\n"
    )));
}
