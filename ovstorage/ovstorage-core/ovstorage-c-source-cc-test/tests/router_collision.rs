// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

/// Shared with the Rust fixtures by path: this crate links no Rust plugin SDK.
#[path = "../../ovstorage-plugin-test/src/polling_listener.rs"]
mod polling_listener;

use std::ffi::{CString, c_char, c_int};
use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

unsafe extern "C" {
    fn ovstorage_c_source_runtime_contracts() -> c_int;
    fn ovstorage_c_source_router_total_collision_contract(
        core_plugin: *const c_char,
        http_plugin: *const c_char,
        endpoint: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_router_collision_shapes_contract(
        core_plugin: *const c_char,
        http_plugin: *const c_char,
        endpoint: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_router_partial_collision_contract(
        core_plugin: *const c_char,
        mini_plugin: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_router_failed_rollback_contract(
        core_plugin: *const c_char,
        mini_plugin: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_anonymous_http_fallback_contract(
        core_plugin: *const c_char,
        http_plugin: *const c_char,
        endpoint: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_router_file_children_contract(core_plugin: *const c_char) -> c_int;
    fn ovstorage_c_source_router_file_case_contract(core_plugin: *const c_char) -> c_int;
    fn ovstorage_c_source_router_retained_child_contract(
        core_plugin: *const c_char,
        mini_plugin: *const c_char,
    ) -> c_int;
    fn ovstorage_c_source_router_route_check_threads_contract(
        core_plugin: *const c_char,
        mini_plugin: *const c_char,
    ) -> c_int;
}

// These small helpers duplicate roundtrip.rs so this test can own the
// process-global log sink without racing the other integration tests.
static RUNTIME_CONTRACTS: OnceLock<c_int> = OnceLock::new();
// The C drivers install a process-global log sink and initialize its mutex.
static CONTRACT_LOCK: Mutex<()> = Mutex::new(());

fn ensure_runtime_contracts() {
    // Every integration test enters this OnceLock before it can build a Stack.
    // That makes the two-thread Stack deterministic even under libtest's
    // default parallel execution and pins first-build-wins semantics once.
    let status = *RUNTIME_CONTRACTS.get_or_init(|| {
        // SAFETY: the C entry point owns its temporary Stacks and returns only
        // after their callbacks have quiesced.
        unsafe { ovstorage_c_source_runtime_contracts() }
    });
    assert_eq!(
        status, 0,
        "the process-global runtime warn/reuse contract failed"
    );
}

fn require_env(name: &str) -> bool {
    std::env::var(name).as_deref() == Ok("1")
}

/// Locate a workspace test-plugin cdylib next to this test binary's target
/// profile dir, building it on demand (`cargo build --lib`) if the artifact is
/// missing — `cargo test -p ovstorage-c-source-cc-test` does not build the
/// workspace's plugin cdylibs. Returns `None` (a skip) when still absent and
/// `require` is false; panics when `require` is set.
///
/// Naming follows each target's cdylib convention: `lib*.so` / `lib*.dylib` on
/// Unix, bare `*.dll` on Windows (MSVC does not prefix `lib`).
fn locate_test_plugin_so(package: &str, stem: &str, require: bool) -> Option<std::path::PathBuf> {
    let filename = if cfg!(target_os = "macos") {
        format!("lib{stem}.dylib")
    } else if cfg!(windows) {
        format!("{stem}.dll")
    } else {
        format!("lib{stem}.so")
    };
    let Some(profile_dir) = std::env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.parent()?.to_path_buf()))
    else {
        assert!(!require, "cannot resolve the target profile dir");
        eprintln!("skipping: cannot resolve the target profile dir");
        return None;
    };
    let path = profile_dir.join(&filename);
    if path.exists() {
        return Some(path);
    }
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut cmd = std::process::Command::new(&cargo);
    cmd.args(["build", "--lib", "--quiet", "--package", package]);
    if !cfg!(debug_assertions) {
        cmd.arg("--release");
    }
    match cmd.status() {
        Ok(status) if status.success() && path.exists() => Some(path),
        other => {
            assert!(
                !require,
                "test plugin `{package}` unavailable at {} (cargo build result: {other:?}) but \
                 OVSTORAGE_REQUIRE_TEST_PLUGINS is set",
                path.display(),
            );
            eprintln!(
                "skipping: test plugin `{package}` not built at {} (cargo build result: {other:?})",
                path.display()
            );
            None
        }
    }
}

struct Request {
    first_line: String,
    authorization: Vec<String>,
}

fn run_http_contract(
    contract: unsafe extern "C" fn(*const c_char, *const c_char, *const c_char) -> c_int,
) -> Option<Vec<Request>> {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let core_plugin = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require,
    )?;
    let http_plugin = locate_test_plugin_so(
        "ovstorage-plugin-http-abi",
        "ovstorage_plugin_http",
        require,
    )?;
    // Load the plugins dynamically: linking their SDK into this binary would
    // collide with the independent C host's ABI reclamation symbols.
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    let http_plugin = CString::new(http_plugin.to_string_lossy().as_bytes()).unwrap();
    let listener = polling_listener::PollingListener::bind_loopback().unwrap();
    let endpoint = CString::new(format!("http://{}", listener.local_addr().unwrap())).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let server_stop = stop.clone();
    let server = std::thread::spawn(move || {
        let mut requests = Vec::new();
        while let Some((mut stream, _)) = listener
            .accept_while(|| !server_stop.load(Ordering::Acquire))
            .expect("fixture accept")
        {
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            let mut request = Vec::new();
            let mut buf = [0u8; 2048];
            while !request.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let size = stream.read(&mut buf).unwrap();
                assert!(size != 0 && request.len() + size <= 8192);
                request.extend_from_slice(&buf[..size]);
            }
            let request = String::from_utf8(request).unwrap();
            requests.push(Request {
                first_line: request.lines().next().unwrap().to_owned(),
                authorization: request
                    .lines()
                    .skip(1)
                    .filter_map(|line| {
                        let (name, value) = line.split_once(':')?;
                        name.eq_ignore_ascii_case("authorization")
                            .then(|| value.trim().to_owned())
                    })
                    .collect(),
            });
            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .unwrap();
        }
        requests
    });
    // SAFETY: all strings stay live until the C driver returns; it owns and
    // destroys its handles and waits for every asynchronous callback.
    let status = unsafe {
        contract(
            core_plugin.as_ptr(),
            http_plugin.as_ptr(),
            endpoint.as_ptr(),
        )
    };
    stop.store(true, Ordering::Release);
    let requests = server.join().unwrap();
    assert_eq!(status, 0, "C host HTTP router contract failed");
    Some(requests)
}

#[test]
fn c_builder_skips_total_http_collisions_but_runtime_add_refuses_them() {
    let Some(requests) = run_http_contract(ovstorage_c_source_router_total_collision_contract)
    else {
        return;
    };

    assert!(
        requests.iter().any(|request| {
            request.first_line.split_whitespace().nth(1) == Some("/case1/assets/obj")
        }),
        "case 1 stat must reach the HTTP fixture"
    );
    // Refused connections can probe the origin before rollback. Only the
    // post-build object requests demonstrate which connection serves traffic.
    let object_requests: Vec<_> = requests
        .iter()
        .filter(|request| {
            request
                .first_line
                .split_whitespace()
                .nth(1)
                .is_some_and(|path| path.starts_with("/case2/") && path.ends_with("/obj"))
        })
        .collect();
    assert!(
        !object_requests.is_empty(),
        "case 2 stat must reach the HTTP fixture"
    );
    for request in object_requests {
        assert_eq!(
            request.authorization,
            ["Basic YWxpY2U6YWxpY2Utc2VjcmV0"],
            "the incumbent must serve {} with Alice's credential only",
            request.first_line,
        );
        assert!(
            request
                .authorization
                .iter()
                .all(|value| !value.contains("Ym9iOmJvYi1zZWNyZXQ="))
        );
    }
}

/// The anonymous http fallback through the C host path: the C contract builds
/// a router over the dlopened http plugin from TOML that grants
/// `anonymous_fallback = ["http"]`, and the same graph without the grant. The
/// granted stack's stat and read of an address no connection serves reach
/// this fixture with no `Authorization` (the C side asserts both succeed, the
/// read returning the fixture's empty body); the ungranted one answers
/// `NoRoute` (the C side asserts that) and sends nothing.
#[test]
fn c_builder_honours_the_anonymous_http_fallback_grant() {
    let Some(requests) = run_http_contract(ovstorage_c_source_anonymous_http_fallback_contract)
    else {
        return;
    };
    let path_of = |request: &Request| {
        request
            .first_line
            .split_whitespace()
            .nth(1)
            .map(str::to_owned)
    };
    let granted: Vec<_> = requests
        .iter()
        .filter(|request| path_of(request).as_deref() == Some("/fallback/granted/obj"))
        .collect();
    assert!(
        granted
            .iter()
            .any(|request| request.first_line.starts_with("HEAD ")),
        "the granted stat must reach the fixture"
    );
    assert!(
        granted
            .iter()
            .any(|request| request.first_line.starts_with("GET ")),
        "the granted read must reach the fixture"
    );
    for request in granted {
        assert!(
            request.authorization.is_empty(),
            "a fallback fetch carries no credential: {:?}",
            request.authorization
        );
    }
    assert!(
        requests
            .iter()
            .all(|request| path_of(request).as_deref() != Some("/fallback/ungranted/obj")),
        "the ungranted stack must send nothing"
    );
}

#[test]
fn c_builder_handles_root_spellings_nested_prefixes_declaration_order_and_invalid_urls() {
    let Some(requests) = run_http_contract(ovstorage_c_source_router_collision_shapes_contract)
    else {
        return;
    };
    let alice = "Basic YWxpY2U6YWxpY2Utc2VjcmV0";
    let bob = "Basic Ym9iOmJvYi1zZWNyZXQ=";
    // Ignore admission probes: post-build stats identify the serving child.
    for (path, credential) in [
        ("/case3/assets/obj", alice),
        ("/case4/a/b/x", bob),
        ("/case4/a/y", alice),
        ("/case5/assets/obj", bob),
    ] {
        let object_requests: Vec<_> = requests
            .iter()
            .filter(|request| request.first_line.split_whitespace().nth(1) == Some(path))
            .collect();
        assert!(
            !object_requests.is_empty(),
            "stat for {path} must reach the HTTP fixture"
        );
        for request in object_requests {
            assert_eq!(
                request.authorization,
                [credential],
                "{} must carry only the selected child's credential",
                request.first_line,
            );
        }
    }
}

#[test]
fn c_builder_keeps_partial_multi_root_collisions_in_declaration_order() {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let Some(core_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require,
    ) else {
        return;
    };
    let Some(mini_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-test-layer",
        "ovstorage_plugin_test_layer",
        require,
    ) else {
        return;
    };
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    let mini_plugin = CString::new(mini_plugin.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: the paths remain live until the C driver destroys its handles
    // and waits for every callback before returning.
    let status = unsafe {
        ovstorage_c_source_router_partial_collision_contract(
            core_plugin.as_ptr(),
            mini_plugin.as_ptr(),
        )
    };
    assert_eq!(
        status, 0,
        "C host multi-root router collision contract failed"
    );
}

#[test]
fn c_builder_tolerates_failed_collision_rollback_and_allows_manual_removal() {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let Some(core_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require,
    ) else {
        return;
    };
    let Some(mini_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-test-layer",
        "ovstorage_plugin_test_layer",
        require,
    ) else {
        return;
    };
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    let mini_plugin = CString::new(mini_plugin.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: the paths remain live until the C driver destroys its handles
    // and waits for every callback before returning.
    let status = unsafe {
        ovstorage_c_source_router_failed_rollback_contract(
            core_plugin.as_ptr(),
            mini_plugin.as_ptr(),
        )
    };
    assert_eq!(
        status, 0,
        "C host failed collision rollback contract failed"
    );
}

#[test]
fn c_builder_rolls_back_colliding_file_children_and_serves_io() {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let Some(core_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS"),
    ) else {
        return;
    };
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: the path stays live until the C driver finishes all callbacks,
    // destroys its handles, and removes its temporary file and directory.
    let status = unsafe { ovstorage_c_source_router_file_children_contract(core_plugin.as_ptr()) };
    assert_eq!(
        status, 0,
        "C host router over file children contract failed"
    );
}

#[test]
fn c_file_roots_route_with_platform_defaults_and_case_overrides() {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let Some(core_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require,
    ) else {
        return;
    };
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: the driver waits for all callbacks, destroys its stacks, and
    // removes its native fixtures before the plugin path leaves scope.
    let status = unsafe { ovstorage_c_source_router_file_case_contract(core_plugin.as_ptr()) };
    assert_eq!(status, 0, "C file root case contract failed");
}

#[test]
fn c_builder_keeps_plugin_alive_for_children_retained_after_router_drop() {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let Some(core_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require,
    ) else {
        return;
    };
    let Some(mini_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-test-layer",
        "ovstorage_plugin_test_layer",
        require,
    ) else {
        return;
    };
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    let mini_plugin = CString::new(mini_plugin.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: the C driver owns the retained child and releases it before
    // returning; both plugin paths remain valid throughout the call.
    let status = unsafe {
        ovstorage_c_source_router_retained_child_contract(
            core_plugin.as_ptr(),
            mini_plugin.as_ptr(),
        )
    };
    assert_eq!(status, 0, "C host retained router child contract failed");
}

/// A route check on a root with associated services lists the root's
/// connections to stamp each service with its publisher's realm. Through the
/// core Router, that listing must start no connection-update bridge thread, on
/// the immediate and the deferred reply paths, while a connection watch does.
#[test]
fn c_route_checks_on_a_service_root_start_no_update_bridge_threads() {
    let _guard = CONTRACT_LOCK.lock().unwrap();
    ensure_runtime_contracts();
    let require = require_env("OVSTORAGE_REQUIRE_TEST_PLUGINS");
    let Some(core_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-core-abi",
        "ovstorage_plugin_core",
        require,
    ) else {
        return;
    };
    let Some(mini_plugin) = locate_test_plugin_so(
        "ovstorage-plugin-test-layer",
        "ovstorage_plugin_test_layer",
        require,
    ) else {
        return;
    };
    let core_plugin = CString::new(core_plugin.to_string_lossy().as_bytes()).unwrap();
    let mini_plugin = CString::new(mini_plugin.to_string_lossy().as_bytes()).unwrap();
    // SAFETY: the paths remain live until the C driver destroys its handles,
    // waits for every callback and resets the metrics sink before returning.
    let status = unsafe {
        ovstorage_c_source_router_route_check_threads_contract(
            core_plugin.as_ptr(),
            mini_plugin.as_ptr(),
        )
    };
    assert_eq!(status, 0, "C host route-check thread contract failed");
}
