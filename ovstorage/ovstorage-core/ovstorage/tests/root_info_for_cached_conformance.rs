// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Synchronous root lookup for layer kinds a `StackConfig` can name. The kind
//! inventory comes from the factories the shipped plugin cdylibs export plus
//! the host's built-in factories (`ovstorage::layers::default_layer_factories`).
//! `build-test-plugins` stages every plugin a release ships
//! (`tools/ovtasks/tests/test_dist.py` holds the two lists together), and
//! `every_staged_plugin_is_accounted_for` holds this file's shipped list to
//! what it stages.
//!
//! The Rust `Stack` facade stamps services asynchronously, so each case probes
//! its composed root layer. The broker daemon installs its host-side wrappers
//! outside the configurable factory graph. Its built-in auth layer resolves
//! the caller principal asynchronously in `root_info_for`.

mod plugin_locator;

use std::collections::BTreeSet;
use std::path::Path;

use ovstorage::{Extensions, Layer, LoadedLayerFactory, StackConfig, Url};

const SHIPPED_PLUGIN_STEMS: &[&str] = &[
    "ovstorage_plugin_core",
    "ovstorage_plugin_cache",
    "ovstorage_plugin_http",
    "ovstorage_plugin_hub_cache",
    "ovstorage_plugin_s3",
    "ovstorage_plugin_gcs",
    "ovstorage_plugin_azure",
    "ovstorage_plugin_huggingface",
    "ovstorage_plugin_opendal",
    "ovstorage_plugin_nucleus",
    "ovstorage_plugin_services_client",
    "ovstorage_plugin_broker",
];

const TEST_FIXTURE_STEMS: &[&str] = &[
    "ovstorage_plugin_example_rust",
    "ovstorage_plugin_test_abi",
    "ovstorage_plugin_test_abi_alloc",
    "ovstorage_plugin_test_incompatible_abi",
    "ovstorage_plugin_test_layer",
];

/// Every plugin `build-test-plugins` stages is either shipped or a test
/// fixture, read from the manifest it writes beside the staged plugins.
#[test]
fn every_staged_plugin_is_accounted_for() {
    let exe = std::env::current_exe().unwrap();
    let profile = exe.parent().unwrap().parent().unwrap();
    let manifest = profile
        .parent()
        .unwrap()
        .join("test-plugins")
        .join("staged-plugins.json");
    let Ok(raw) = std::fs::read(&manifest) else {
        assert!(
            std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"),
            "{} is missing but OVSTORAGE_REQUIRE_TEST_PLUGINS is set: run \
             `make build-test-plugins`",
            manifest.display()
        );
        eprintln!(
            "skipping the staged plugin inventory: {} is missing",
            manifest.display()
        );
        return;
    };
    let json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    let staged: BTreeSet<&str> = json["staged"]
        .as_array()
        .expect("the manifest lists the staged plugins")
        .iter()
        .map(|stem| stem.as_str().unwrap())
        .collect();
    let classified: BTreeSet<&str> = SHIPPED_PLUGIN_STEMS
        .iter()
        .chain(TEST_FIXTURE_STEMS)
        .copied()
        .collect();
    assert_eq!(
        staged, classified,
        "classify every staged plugin as shipped or as a test fixture"
    );
}

enum Case {
    Serves {
        config: String,
        address: Url,
        expected_owner: Option<&'static str>,
    },
    NeedsIo {
        config: String,
        address: Url,
        reason: &'static str,
    },
    SeededInCrate {
        config: String,
        address: Url,
        test: &'static str,
        why: &'static str,
    },
}

fn cases(dir: &Path) -> Vec<(&'static str, Case)> {
    let root = Url::from_directory_path(dir).unwrap();
    let address = root.join("a.usd").unwrap();
    let file_layer = format!("[ovstorage.layers.file]\nroot = \"{root}\"");
    let file_stack = format!("[ovstorage]\nroot = 'file'\n{file_layer}");
    let cache_root = toml::Value::String(dir.join("cache").to_str().unwrap().to_owned());
    let mut cases = vec![
        (
            "file",
            Case::Serves {
                config: file_stack.clone(),
                address: address.clone(),
                expected_owner: None,
            },
        ),
        (
            "file",
            Case::NeedsIo {
                config: format!("{file_stack}\nconfine_to_root = true"),
                address: address.clone(),
                reason: "realpath containment canonicalizes the root",
            },
        ),
        (
            "alias",
            Case::Serves {
                config: r#"
[ovstorage]
root = "alias"

[ovstorage.layers.alias]
inner = "router"
[[ovstorage.layers.alias.aliases]]
from = "https://assets.example.test/models/"
to = "s3://assets/"

[ovstorage.layers.router]
children = ["http", "s3"]
[ovstorage.layers.http]
anonymous_fallback = ["https"]
[ovstorage.layers.s3]
bucket = "assets"
region = "us-west-2"
"#
                .into(),
                address: Url::parse("https://assets.example.test/models/a.usd").unwrap(),
                expected_owner: Some("s3"),
            },
        ),
    ];
    let s3 = "anonymous_fallback = ['s3']\nbucket = 'assets'\nregion = 'us-west-2'";
    let fs_root = toml::Value::String(dir.to_str().unwrap().to_owned());
    let opendal = format!("service = 'fs'\nroot = {fs_root}");
    for (kind, settings, url, expected_owner) in [
        (
            "http",
            "anonymous_fallback = ['http', 'https']",
            "https://assets.example.test/a.usd",
            None,
        ),
        ("s3", s3, "s3://other-bucket/a.usd", None),
        ("s3", s3, "s3://assets/a.usd", Some("s3")),
        (
            "gcs",
            "anonymous_fallback = ['gs']",
            "gs://assets/a.usd",
            None,
        ),
        (
            "azure",
            "anonymous_fallback = ['azure']",
            "azure://account/container/a.usd",
            None,
        ),
        (
            "nucleus",
            "signed_in_fallback = ['omniverse']",
            "omniverse://nucleus.example.test/a.usd",
            None,
        ),
        (
            "huggingface",
            "repo_id = 'acme/demo'",
            "hf://models/acme/demo/a.usd",
            Some("huggingface"),
        ),
        (
            "opendal",
            opendal.as_str(),
            "opendal://fs/a.usd",
            Some("opendal"),
        ),
    ] {
        cases.push((
            kind,
            Case::Serves {
                config: format!(
                    "[ovstorage]\nroot = '{kind}'\n[ovstorage.layers.{kind}]\n{settings}"
                ),
                address: Url::parse(url).unwrap(),
                expected_owner,
            },
        ));
    }
    for (kind, url, test, why) in [
        (
            "omniverse-storage-service",
            "omniverse://unserved.example.test/a.usd",
            "ovstorage_plugin_services_client::layer::tests::root_info_for_cached_answers_a_served_address_and_declines_a_miss",
            "the storage service supplies the connection's roots during discovery",
        ),
        (
            "broker",
            "s3://unserved-bucket/a.usd",
            "ovstorage_plugin_broker::layer::tests::root_info_for_cached_answers_a_served_address_and_declines_a_miss",
            "the upstream broker supplies the connection's roots via ListAddressRoots",
        ),
    ] {
        cases.push((
            kind,
            Case::SeededInCrate {
                config: format!("[ovstorage]\nroot = '{kind}'\n[ovstorage.layers.{kind}]"),
                address: Url::parse(url).unwrap(),
                test,
                why,
            },
        ));
    }
    let byte_cache = format!("inner = 'file'\ncache_root = {cache_root}");
    for (kind, settings) in [
        ("router", "children = ['file']"),
        ("alias", "inner = 'file'"),
        ("retry", "inner = 'file'"),
        ("hide", "inner = 'file'"),
        ("copy_rename_fallback", "inner = 'file'"),
        ("metadata_cache", "inner = 'file'"),
        ("byte_cache", byte_cache.as_str()),
        ("redirect_follower", "inner = 'file'"),
        ("hub_cache", "inner = 'file'\nendpoint = '127.0.0.1:0'"),
    ] {
        let config = format!(
            "[ovstorage]\nroot = '{kind}'\n[ovstorage.layers.{kind}]\n{settings}\n{file_layer}"
        );
        cases.push((
            kind,
            Case::Serves {
                config,
                address: address.clone(),
                expected_owner: None,
            },
        ));
    }
    cases
}

async fn check_case(case: &Case, factories: &[LoadedLayerFactory]) -> Result<(), String> {
    let (config, address) = match case {
        Case::Serves {
            config, address, ..
        }
        | Case::SeededInCrate {
            config, address, ..
        }
        | Case::NeedsIo {
            config, address, ..
        } => (config, address),
    };
    let config = StackConfig::from_toml_str(config).map_err(|e| format!("parse config: {e}"))?;
    let stack = ovstorage::host::build_stack(&config, factories.to_vec())
        .await
        .map_err(|e| format!("build stack: {e}"))?;
    let layer = Layer::inner_layer(stack.as_ref()).ok_or("stack has no root layer")?;
    let cx = Extensions::new();
    let sync = layer.root_info_for_cached(address, &cx);
    match case {
        Case::Serves { expected_owner, .. } => {
            let info = sync
                .ok_or_else(|| format!("root_info_for_cached declined for {address}"))?
                .map_err(|e| format!("root_info_for_cached failed: {e}"))?;
            if info.connection_id.is_some() != expected_owner.is_some()
                || info.owning_target.as_deref() != *expected_owner
            {
                return Err(format!(
                    "expected connection owner {expected_owner:?} for {address}, got {info:?}"
                ));
            }
            let expected = layer
                .root_info_for(address, &cx, None)
                .await
                .map_err(|e| format!("root_info_for failed: {e}"))?;
            if info != expected {
                return Err(format!(
                    "root_info_for_cached gave {info:?}, async gave {expected:?}"
                ));
            }
        }
        Case::NeedsIo { reason, .. } => {
            if let Some(answer) = sync {
                return Err(format!("expected None because {reason}, got {answer:?}"));
            }
        }
        Case::SeededInCrate { test, why, .. } => {
            if let Some(answer) = sync {
                return Err(format!(
                    "expected None for {address} because {why}, got {answer:?}. Served roots are covered by {test}"
                ));
            }
        }
    }
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shipped_layer_kinds_answer_root_info_for_cached() {
    let dir = tempfile::tempdir().unwrap();
    ovstorage::init_auth_substrate(Some(dir.path())).unwrap();
    let mut factories = Vec::new();
    for &stem in SHIPPED_PLUGIN_STEMS {
        let Some(path) = plugin_locator::plugin_so(stem) else {
            eprintln!("skipping root_info_for_cached conformance: {stem} is not staged");
            return;
        };
        // SAFETY: the locator selects a trusted workspace-built plugin.
        let loaded = unsafe { ovstorage::load_layer_plugin(path, false) }
            .unwrap_or_else(|e| panic!("could not load {stem}: {e}"));
        factories.extend(loaded);
    }
    // `build_stack` registers the host's built-in factories itself.
    let kinds: BTreeSet<_> = ovstorage::layers::default_layer_factories()
        .iter()
        .chain(&factories)
        .map(|f| f.descriptor().kind)
        .collect();

    let cases = cases(dir.path());
    let mut failures = Vec::new();
    for kind in &kinds {
        if !cases.iter().any(|(name, _)| name == kind) {
            failures.push(format!("{kind}: exported kind has no case"));
        }
    }
    for (kind, case) in cases {
        if !kinds.contains(kind) {
            failures.push(format!("{kind}: case has no corresponding factory"));
        } else if let Err(failure) = check_case(&case, &factories).await {
            failures.push(format!("{kind}: {failure}"));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Whether the kernel walks `path` from its path cache alone, without a
/// symbolic link on the way: the probe a `confine_to_root` root's cached
/// lookup makes. A kernel without `openat2`, or a sandbox that denies it,
/// answers false.
#[cfg(target_os = "linux")]
fn cache_only_walk_available(path: &std::path::Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    /// `struct open_how` of `openat2(2)`.
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    const RESOLVE_CACHED: u64 = 0x20;

    let path = std::ffi::CString::new(path.as_os_str().as_bytes()).unwrap();
    let how = OpenHow {
        flags: (libc::O_PATH | libc::O_CLOEXEC) as u64,
        mode: 0,
        resolve: RESOLVE_CACHED | RESOLVE_NO_SYMLINKS,
    };
    // SAFETY: `path` is a NUL-terminated string and `how` a live `open_how`
    // of the size passed; the kernel reads both and keeps neither.
    let fd = unsafe {
        libc::syscall(
            libc::SYS_openat2,
            libc::AT_FDCWD,
            path.as_ptr(),
            &how as *const OpenHow,
            std::mem::size_of::<OpenHow>(),
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is the descriptor the call above opened, owned here alone.
    unsafe { libc::close(fd as libc::c_int) };
    true
}

/// Through a `Stack`, a `confine_to_root` file root answers a cached,
/// link-free path from memory as the async lookup does, and an address of
/// another scheme that names the same local path is no file address on
/// either lookup.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn confined_file_root_cached_lookup_matches_the_async_one_through_stack() {
    let dir = tempfile::tempdir().unwrap();
    // The jail check compares canonical paths, so the root is named by one.
    let base = std::fs::canonicalize(dir.path()).unwrap();
    std::fs::write(base.join("scene.usd"), b"scene").unwrap();
    let root = Url::from_directory_path(&base).unwrap();
    let config = format!(
        "[ovstorage]\nroot = 'file'\n[ovstorage.layers.file]\nroot = \"{root}\"\nconfine_to_root = true"
    );
    let config = StackConfig::from_toml_str(&config).unwrap();
    let stack = ovstorage::host::build_stack(&config, Vec::new())
        .await
        .unwrap();
    let cx = Extensions::new();

    let scene = root.join("scene.usd").unwrap();
    let settled = stack
        .root_info_for_address(scene.as_str(), &cx, None)
        .await
        .unwrap();
    assert_eq!(settled.root, root);
    // A kernel without the cache-only walk leaves the address to the async
    // lookup; where the walk is there the cached lookup has to answer, and
    // it gives the same root.
    let walk_available = cache_only_walk_available(&base.join("scene.usd"));
    let cached = stack.root_info_for_address_cached(scene.as_str(), &cx);
    assert!(
        cached.is_some() || !walk_available,
        "the kernel walks the path from its cache, so the lookup must not decline"
    );
    if let Some(cached) = cached {
        assert_eq!(cached.unwrap(), settled);
    }

    let foreign = format!("https://localhost{}", scene.path());
    let settled = stack
        .root_info_for_address(&foreign, &cx, None)
        .await
        .unwrap_err();
    assert_eq!(settled.code(), ovstorage::ErrorCode::NoRoute);
    let cached = stack
        .root_info_for_address_cached(&foreign, &cx)
        .expect("an address of another scheme meets no jail")
        .unwrap_err();
    assert_eq!(cached.code(), ovstorage::ErrorCode::NoRoute);
}
