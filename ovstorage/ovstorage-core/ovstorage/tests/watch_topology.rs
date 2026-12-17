// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! C file Layer -> Rust router/follower/alias -> C watch consumer.
//!
//! The staged handoff fixture keeps the C runtime in a separate image, as in
//! handoff_c_source.rs. Linking this test in ovstorage-c-source-cc-test collides
//! on the C archive's and Rust rlib's `ovstorage_plugin_*` definitions. The
//! staging script compiles the shared C topology assertions into the fixture,
//! including a Windows DLL exposing the same producer and consumer entries.

use ovstorage_layer::LayerConfig;
use ovstorage_plugin::ffi::LayerHandle;
use ovstorage_plugin::thunks_v2::{export_handle, import_handle};
use ovstorage_plugin::{RouterFactory, WrapperFactory};
use ovstorage_plugin_core::{AliasWrapperFactory, RouterFactoryImpl};
use ovstorage_plugin_http::RedirectFollowerWrapperFactory;

fn fixture_path() -> std::path::PathBuf {
    let exe = std::env::current_exe().expect("test executable path");
    let target = exe.ancestors().nth(3).expect("target directory");
    let filename = if cfg!(target_os = "windows") {
        "ovsx_c_source_handoff_fixture.dll"
    } else if cfg!(target_os = "macos") {
        "libovsx_c_source_handoff_fixture.dylib"
    } else {
        "libovsx_c_source_handoff_fixture.so"
    };
    target.join("test-plugins").join(filename)
}

#[tokio::test]
async fn rust_host_bridges_raw_c_default_table_watches() {
    use futures::StreamExt as _;
    use ovstorage_layer::{ChangeEvent, ChangeKind, Request, WatchDirectoryRequest};

    type Create = unsafe extern "C" fn(std::ffi::c_int) -> LayerHandle;
    let path = fixture_path();
    // The bridge owns detached producer threads; its image stays mapped until exit.
    // SAFETY: the staging script compiles this fixture with our current ABI headers.
    let image = std::mem::ManuallyDrop::new(unsafe {
        libloading::Library::new(&path).unwrap_or_else(|error| {
            panic!(
                "load {}: {error}; run `make build-test-plugins`",
                path.display()
            )
        })
    });
    // SAFETY: the fixture exports this exact constructor signature.
    let create = unsafe {
        *image
            .get::<Create>(b"ovstorage_c_source_default_watch_layer\0")
            .expect("raw C default-table constructor")
    };
    for (passthrough, suffix) in [(0, "unsupported"), (1, "passthrough")] {
        // SAFETY: create transfers a raw C LayerHandle directly, with no C host proxy.
        let layer = unsafe { import_handle(create(passthrough)) }
            .expect("import raw C default-table layer");
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let mut stream = layer
                .watch_directory(
                    Request::new(WatchDirectoryRequest {
                        prefix: "file:///default-watch/".parse().unwrap(),
                        options: Default::default(),
                    }),
                    None,
                )
                .await
                .expect("default push slot must reach the C layer's pull override")
                .into_stream();
            let event = stream.next().await.expect("decorated event").unwrap();
            let ChangeEvent::Object {
                address,
                kind,
                size,
                ..
            } = event
            else {
                panic!("expected the raw C layer's pull event");
            };
            assert_eq!(address.as_str(), format!("file:///default-watch/{suffix}"));
            assert_eq!(kind, ChangeKind::Created);
            assert_eq!(size, Some(761));
            assert!(
                stream.next().await.is_none(),
                "one terminal follows the event"
            );
        })
        .await
        .expect("C default-table bridge delivery deadline");
    }
}

#[test]
fn rust_hosted_reexport_bounds_watch_threads() {
    const CHILD: &str = "OVSTORAGE_RUST_WATCH_TOPOLOGY_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let auth = tempfile::tempdir().expect("auth scratch directory");
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rust_hosted_reexport_bounds_watch_threads",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("OVSTORAGE_AUTH_DIR", auth.path())
            .env("OVSTORAGE_C_WATCH_SCAN_THREADS", "2")
            .output()
            .expect("start isolated Rust watch topology process");
        assert!(
            output.status.success(),
            "Rust re-export topology failed: {}\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    let path = fixture_path();
    if !path.exists() {
        assert!(
            std::env::var("OVSTORAGE_REQUIRE_TEST_PLUGINS").as_deref() != Ok("1"),
            "missing C handoff fixture at {}; run `make build-test-plugins`",
            path.display()
        );
        eprintln!("skipping Rust watch topology: missing {}", path.display());
        return;
    }

    type Export = unsafe extern "C" fn() -> LayerHandle;
    type HostCount = extern "C" fn() -> usize;
    type Run = unsafe extern "C" fn(LayerHandle, HostCount) -> std::ffi::c_int;
    /// The ovstorage threads this image starts (the export bridge, the plugin
    /// runtime and the wrappers' threads), counted by their runtime-thread
    /// mark, so the C routine bounds them without counting the threads the
    /// test harness or the operating system start.
    extern "C" fn host_count() -> usize {
        ovstorage_plugin::runtime_thread::marked_thread_count()
    }
    // The C runtime owns process-lifetime workers. Keep its code mapped until
    // process exit, including after every imported/exported handle is dropped.
    // SAFETY: _test_plugins.py builds this fixture from our C sources and ABI headers.
    let image = std::mem::ManuallyDrop::new(unsafe {
        libloading::Library::new(&path).expect("load staged C handoff fixture")
    });
    // SAFETY: the C fixture declares exactly these signatures. The image is
    // pinned, the export transfers ownership to Rust, and run consumes it back.
    let (export, run) = unsafe {
        (
            *image
                .get::<Export>(b"ovstorage_c_source_watch_topology_export\0")
                .expect("C stack export entry"),
            *image
                .get::<Run>(b"ovstorage_c_source_watch_topology_imported\0")
                .expect("C topology entry"),
        )
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("factory runtime");
    let layer = runtime.block_on(async {
        // SAFETY: export mints an owned ABI-27 C LayerHandle, consumed once.
        let files = unsafe { import_handle(export()) }.expect("import C file stack");
        let config = LayerConfig::new();
        let router = RouterFactoryImpl
            .create_router("router", &config, vec![files], None)
            .await
            .expect("create Rust router");
        let follower = RedirectFollowerWrapperFactory
            .create_wrapper("follower", &config, router, None)
            .await
            .expect("create Rust redirect follower");
        AliasWrapperFactory::default()
            .create_wrapper("alias", &config, follower, None)
            .await
            .expect("create Rust alias")
    });
    // SAFETY: run consumes the exported handle and retains callback state
    // until all 440 subscriptions terminate. No C API archive symbol is used.
    assert_eq!(unsafe { run(export_handle(layer), host_count) }, 0);
}
