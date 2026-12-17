// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

//! Builds and links the standalone C source distribution into the test harness.

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

/// Shipped C headers, each compiled as a standalone C99 TU and a standalone
/// C++17 TU so a header regression fails this crate instead of the first
/// downstream consumer. The C++20 wrapper `ovstorage.hpp` is C++-only, needs
/// C++20, and has its own list below. The C++17 wrapper `ovstorage_cxx17.hpp`
/// is C++-only too, so it joins the C++17 list here and the C++20 list below:
/// a C++20 host includes it as well.
const HEADER_CONFORMANCE_C: &[&str] = &[
    "tests/cc/header_ovstorage_c.c",
    "tests/cc/header_defaults_c.c",
    "tests/cc/header_plugin_c.c",
    // Exposes the shipped EffectivePermissions constants so roundtrip.rs
    // can compare them against ovstorage-layer's Rust bit values.
    "tests/cc/permissions_probe_c.c",
    // Exposes the file backend's read-only rule with an explicit platform so
    // roundtrip.rs checks its Windows directory branch on every platform.
    "tests/cc/readonly_rule_c.c",
];

const HEADER_CONFORMANCE_CPP17: &[&str] = &[
    "tests/cc/header_ovstorage_cpp17.cpp",
    "tests/cc/header_defaults_cpp17.cpp",
    "tests/cc/header_plugin_cpp17.cpp",
    // Expands the __cplusplus arm of the EffectivePermissions macros —
    // macros are only checked when expanded, so the C++ arm needs its own
    // probe alongside the C one.
    "tests/cc/permissions_probe_cpp17.cpp",
    // The C++17 wrapper, at its own floor.
    "tests/cc/header_cxx17_cpp17.cpp",
];

/// The shipped C++20 wrapper is async-only and needs `<coroutine>`, so its
/// conformance TU compiles at C++20. It is gated on [`probe_cpp20`]. The C++17
/// wrapper is compiled here as well: `-Wdeprecated-declarations` is on under
/// `-Wall -Werror`, so a call C++20 deprecates that the header parses (such as
/// `std::filesystem::u8path`) fails this TU.
const HEADER_CONFORMANCE_CPP20: &[&str] = &[
    "tests/cc/header_hpp_cpp20.cpp",
    "tests/cc/header_cxx17_cpp20.cpp",
];

/// Set in CI, where the toolchain is known to clear the documented C++20
/// floor. Turns an unsupported-compiler skip into a hard build failure, so
/// the C++20 coverage cannot silently self-disable when a runner image
/// changes or the wrapper stops compiling.
const REQUIRE_CPP20_ENV: &str = "OVSTORAGE_REQUIRE_CPP20";

/// Set in CI, where ThreadSanitizer is expected to work. Without TSan the
/// `sync_wait` regression still builds and runs, but it can only catch a
/// wrong outcome or a hang — both of which the unfixed, stack-owned
/// rendezvous passes. Requiring it keeps that leg from self-disabling.
const REQUIRE_TSAN_ENV: &str = "OVSTORAGE_REQUIRE_TSAN";

/// Local-only acknowledgement for a diagnosed coroutine-frame compiler race.
/// It cannot weaken CI's required-TSan coverage.
const ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN_ENV: &str = "OVSTORAGE_ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN";

/// Whether the *target* is MSVC.
///
/// One spelling, deliberately. This was written two ways in this file — the
/// literal `CARGO_CFG_TARGET_ENV` comparison and `cc::Tool::is_like_msvc()` —
/// and the two disagree under clang-cl, which targets MSVC while the tool is
/// clang. A build that picked one predicate for its flags and the other for
/// its command construction would emit a mismatched mixture.
///
/// Use this for anything keyed on the TARGET ABI (flag spellings, feature
/// tests). Use `tool.is_like_msvc()` only where the question is genuinely
/// about the driver being invoked.
fn target_is_msvc() -> bool {
    std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc")
}

fn configure_common(build: &mut cc::Build, include_dir: &Path) {
    build.include(include_dir);
    if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
        build
            .define("_POSIX_C_SOURCE", Some("200809L"))
            .define("_XOPEN_SOURCE", Some("700"))
            .define("_FILE_OFFSET_BITS", Some("64"));
    }
    if target_is_msvc() {
        build.flag("/W4");
    } else {
        build
            .flag_if_supported("-Wall")
            .flag_if_supported("-Wextra");
    }
    build
        .warnings(true)
        // A warning in the shipped sources (or in this crate's gate TUs)
        // must fail the build here rather than surface in a downstream
        // consumer's -Werror build of the vendored tree.
        .warnings_into_errors(true);
}

fn c_build(include_dir: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    configure_common(&mut build, include_dir);
    if target_is_msvc() {
        build.std("c11");
    } else {
        build.std("c99");
        for flag in C_TYPE_MISMATCH_ERRORS {
            build.flag(flag);
        }
        for flag in CLANG_C_TYPE_MISMATCH_ERRORS {
            build.flag_if_supported(flag);
        }
    }
    build
}

/// The pointer and function-pointer type mismatches MSVC's `/W4 /WX` build
/// rejects in C, rejected as errors by gcc and clang too, so a mistake fails
/// on every platform rather than only on `c-source-windows`. Each line names
/// the MSVC diagnostic it mirrors. `warnings_into_errors` already promotes
/// these; naming them keeps them errors in any build that drops `-Werror`.
const C_TYPE_MISMATCH_ERRORS: [&str; 3] = [
    // C4133 (incompatible types) and C4113 (differing parameter lists): a
    // pointer, or a function pointer whose parameters differ, assigned
    // across types.
    "-Werror=incompatible-pointer-types",
    // C4047 (differing levels of indirection): an integer assigned to a
    // pointer, or a pointer to an integer.
    "-Werror=int-conversion",
    // C4013: a call to an undeclared function.
    "-Werror=implicit-function-declaration",
];

/// Clang's names for the function-pointer half of C4133, added only where
/// the compiler accepts them. `-strict` covers a function returning an enum
/// assigned to a pointer whose function returns `uint32_t`, as a plugin's
/// `OvStoragePlugin_StreamStep` step function assigned to an ABI `next_fn`
/// is; MSVC rejects that as C4133. GCC has no equivalent: an enum without negative
/// values is compatible with `unsigned int` under GCC, so the two function
/// types are compatible there and only `-Wc++-compat` (which also rejects
/// every implicit `void *` conversion) reports the assignment.
const CLANG_C_TYPE_MISMATCH_ERRORS: [&str; 2] = [
    "-Werror=incompatible-function-pointer-types",
    "-Werror=incompatible-function-pointer-types-strict",
];

fn cpp17_build(include_dir: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    configure_common(&mut build, include_dir);
    build.cpp(true).std("c++17");
    if target_is_msvc() {
        build.flag("/EHsc");
    }
    build
}

fn cpp20_build(include_dir: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    configure_common(&mut build, include_dir);
    build.cpp(true).std("c++20");
    if target_is_msvc() {
        build.flag("/EHsc");
    }
    build
}

/// Capability probe for the shipped C++ wrapper: compile a translation unit
/// whose entire content is `#include "ovstorage.hpp"` at `-std=c++20`.
///
/// This is a capability check, not a version comparison, because the version
/// numbers in the documented floor (GCC 13+, Clang 17+, MSVC 19.40+) are not
/// what a compiler reports about itself in a way `cc` can compare portably —
/// and because a narrower probe is not equivalent. A two-line `co_await`
/// translation unit compiles under GCC 11, which then rejects `ovstorage.hpp`
/// ("no suspend point info for `co_await`" in `Stack::build`, whose awaiter is
/// a class local to the coroutine body). Compiling the header itself is the
/// only probe that answers the question actually being asked.
///
/// Returns the compiler diagnostics on failure. Warnings stay off here: this
/// asks "can this toolchain build the wrapper at all", and the real
/// conformance TU below re-compiles it under `-Wall -Wextra -Werror`.
fn probe_cpp20(include_dir: &Path) -> Result<(), String> {
    let probe_dir = out_dir().join("cpp20_probe");
    fs::create_dir_all(&probe_dir)
        .unwrap_or_else(|error| panic!("failed to create {}: {error}", probe_dir.display()));
    let source = probe_dir.join("cpp20_probe.cpp");
    fs::write(&source, "#include \"ovstorage.hpp\"\n")
        .unwrap_or_else(|error| panic!("failed to write {}: {error}", source.display()));

    let mut build = cc::Build::new();
    build
        .include(include_dir)
        .cpp(true)
        .std("c++20")
        .file(&source)
        .out_dir(&probe_dir)
        // The probe archive is never linked, so it must not emit link flags.
        .cargo_metadata(false)
        .warnings(false);
    if target_is_msvc() {
        build.flag("/EHsc");
    }
    build
        .try_compile("ovstorage_c_source_cpp20_probe")
        .map_err(|error| error.to_string())
}

fn c_source_files(source_dir: &Path) -> Vec<PathBuf> {
    let entries = fs::read_dir(source_dir)
        .unwrap_or_else(|error| panic!("failed to read {}: {error}", source_dir.display()));
    let mut files = entries
        .map(|entry| {
            entry
                .unwrap_or_else(|error| {
                    panic!(
                        "failed to read an entry in {}: {error}",
                        source_dir.display()
                    )
                })
                .path()
        })
        .filter(|path| path.extension() == Some(OsStr::new("c")))
        .collect::<Vec<_>>();
    files.sort();
    assert!(
        !files.is_empty(),
        "standalone C source set is empty: {}",
        source_dir.display()
    );
    files
}

fn main() {
    // The acknowledgement is local-only. Two gates make that structural rather
    // than a convention: it may not be combined with required ThreadSanitizer,
    // and it is refused outright under GitHub Actions or any CI that sets `CI`,
    // so no workflow can silence the coroutine-frame probe.
    let acknowledged = std::env::var(ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN_ENV).as_deref() == Ok("1");
    assert!(
        !(std::env::var(REQUIRE_TSAN_ENV).as_deref() == Ok("1") && acknowledged),
        "{REQUIRE_TSAN_ENV}=1 and {ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN_ENV}=1 are contradictory: \
         the acknowledgement is local-only, and CI must not carry it"
    );
    let in_ci = std::env::var_os("GITHUB_ACTIONS").is_some()
        || std::env::var("CI").is_ok_and(|v| !matches!(v.trim(), "" | "0" | "false"));
    assert!(
        !(acknowledged && in_ci),
        "{ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN_ENV}=1 is refused in CI (GITHUB_ACTIONS or CI is \
         set): the acknowledgement is local-only; remove it from the workflow environment"
    );

    let manifest_dir = PathBuf::from(
        std::env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR is set by Cargo"),
    );
    // This crate is at ovstorage-core/ovstorage-c-source-cc-test, exactly two
    // levels below the repository root.
    let repo_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("walk two levels from the crate to the repository root");
    let source_root = repo_root.join("ovstorage-c-source");
    let source_dir = source_root.join("src");
    let include_dir = source_root.join("include");
    assert_c_type_mismatches_rejected(&include_dir);
    let roundtrip_c = manifest_dir.join("tests/cc/roundtrip_c.c");
    let roundtrip_cpp20 = manifest_dir.join("tests/cc/roundtrip_cpp20.cpp");
    let cxx17_wrapper = manifest_dir.join("tests/cc/cxx17_wrapper.cpp");
    let two_copy_cxx17_lib = manifest_dir.join("tests/cc/two_copy_cxx17_lib.cpp");
    let two_copy_cxx17_main = manifest_dir.join("tests/cc/two_copy_cxx17_main.c");
    let etag_strength_abi_cpp20 = manifest_dir.join("tests/cc/etag_strength_abi_cpp20.cpp");
    let cache_invalidate_cpp20 = manifest_dir.join("tests/cc/cache_invalidate_cpp20.cpp");
    let versioned_address_abi_cpp20 = manifest_dir.join("tests/cc/versioned_address_abi_cpp20.cpp");
    let watch_topology_c = manifest_dir.join("tests/cc/watch_topology_c.c");
    let watch_push_c = manifest_dir.join("tests/cc/watch_push_c.c");
    let native_watch_c = manifest_dir.join("tests/cc/native_watch.c");
    let native_watch_contracts_c = manifest_dir.join("tests/cc/native_watch_contracts.c");
    let native_watch_latency_c = manifest_dir.join("tests/cc/native_watch_latency.c");
    let streams_c = manifest_dir.join("tests/cc/streams_c.c");
    let cache_cancel_c = manifest_dir.join("tests/cc/cache_cancel_c.c");
    let declined_release_c = manifest_dir.join("tests/cc/declined_release_c.c");
    let handoff_c = manifest_dir.join("tests/cc/handoff_c.c");
    let bytes_ownership_c = manifest_dir.join("tests/cc/bytes_ownership_c.c");
    let auth_code_names_c = manifest_dir.join("tests/cc/auth_code_names_c.c");
    let error_code_names_c = manifest_dir.join("tests/cc/error_code_names_c.c");
    let stack_async_c = manifest_dir.join("tests/cc/stack_async_c.c");
    let persistence_id_c = manifest_dir.join("tests/cc/persistence_id_c.c");
    let checkpoint_message_c = manifest_dir.join("tests/cc/checkpoint_message_c.c");
    let checkpoint_message_cxx17 = manifest_dir.join("tests/cc/checkpoint_message_cxx17.cpp");
    let checkpoint_message_cpp20 = manifest_dir.join("tests/cc/checkpoint_message_cpp20.cpp");
    let cache_watch_sync_c = manifest_dir.join("tests/cc/cache_watch_sync_c.c");
    let local_delegate_pinning_c = manifest_dir.join("tests/cc/local_delegate_pinning_c.c");
    let root_info_for_cached_cpp17 = manifest_dir.join("tests/cc/root_info_for_cached_cpp17.cpp");
    let local_delegate_pinning_cxx17 =
        manifest_dir.join("tests/cc/local_delegate_pinning_cxx17.cpp");
    let local_delegate_pinning_cpp20 =
        manifest_dir.join("tests/cc/local_delegate_pinning_cpp20.cpp");
    let router_collision_c = manifest_dir.join("tests/cc/router_collision_c.c");
    let router_collision_partial_c = manifest_dir.join("tests/cc/router_collision_partial_c.c");
    let router_route_check_threads_c = manifest_dir.join("tests/cc/router_route_check_threads_c.c");
    let layer_config_keys_c = manifest_dir.join("tests/cc/layer_config_keys_c.c");
    let stack_build_parked_c = manifest_dir.join("tests/cc/stack_build_parked_c.c");
    let stack_build_parked_cpp = manifest_dir.join("tests/cc/stack_build_parked_cpp.cpp");
    let auth_event_stub_c = manifest_dir.join("tests/cc/auth_event_stub_c.c");
    let auth_decoder_plugin_fixture = manifest_dir.join("tests/cc/auth_decoder_plugin_fixture.c");
    let auth_decoder_plugin_host = manifest_dir.join("tests/cc/auth_decoder_plugin_host.c");
    let plugin_log_host = manifest_dir.join("tests/cc/plugin_log_host.c");
    let credential_authority_c = manifest_dir.join("tests/cc/credential_authority_c.c");
    let plugin_log_fixture = manifest_dir.join("tests/cc/plugin_log_fixture.c");
    let plugin_metrics_host = manifest_dir.join("tests/cc/plugin_metrics_host.c");
    let plugin_metrics_fixture = manifest_dir.join("tests/cc/plugin_metrics_fixture.c");
    let plugin_metrics_cpp20 = manifest_dir.join("tests/cc/plugin_metrics_cpp20.cpp");
    let auth_credential_ownership = manifest_dir.join("tests/cc/auth_credential_ownership_main.c");
    let credential_store_process_driver =
        manifest_dir.join("tests/cc/credential_store_process_main.c");
    let sync_wait_race = manifest_dir.join("tests/cc/sync_wait_destroy_race.cpp");
    let callback_boundaries = manifest_dir.join("tests/cc/callback_boundaries_cpp20.cpp");
    let secret_wipe_c = manifest_dir.join("tests/cc/secret_wipe_c.c");
    let stack_build_abandon_repro = manifest_dir.join("tests/cc/stack_build_abandon_repro.c");
    let abandon_inner_fixture = manifest_dir.join("tests/cc/abandon_inner_fixture.c");
    let two_copy_facade = manifest_dir.join("tests/cc/two_copy_facade.c");
    let two_copy_host = manifest_dir.join("tests/cc/two_copy_host.c");
    let two_copy_wrapper_fixture = manifest_dir.join("tests/cc/two_copy_wrapper_fixture.c");
    let completeness = manifest_dir.join("completeness.c");
    let header_conformance_c = HEADER_CONFORMANCE_C
        .iter()
        .map(|relative| manifest_dir.join(relative))
        .collect::<Vec<_>>();
    let header_conformance_cpp17 = HEADER_CONFORMANCE_CPP17
        .iter()
        .map(|relative| manifest_dir.join(relative))
        .collect::<Vec<_>>();
    let header_conformance_cpp20 = HEADER_CONFORMANCE_CPP20
        .iter()
        .map(|relative| manifest_dir.join(relative))
        .collect::<Vec<_>>();
    let source_files = c_source_files(&source_dir);
    // The `task<T>` regressions are standalone executables like the abandon
    // repro and the sync_wait race, and need watching for the same reason: the
    // nested compile is opaque to cargo, so without this an edit to one leaves
    // the stale binary in `OUT_DIR` and the test keeps certifying the old code.
    let task_drop_sources = TASK_DROP_REPROS
        .iter()
        .map(|(source_name, ..)| manifest_dir.join("tests/cc").join(source_name))
        .collect::<Vec<_>>();
    let target_is_unix = std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix");

    for path in source_files
        .iter()
        .chain([
            &roundtrip_c,
            &roundtrip_cpp20,
            &cxx17_wrapper,
            &two_copy_cxx17_lib,
            &two_copy_cxx17_main,
            &etag_strength_abi_cpp20,
            &cache_invalidate_cpp20,
            &versioned_address_abi_cpp20,
            &streams_c,
            &watch_push_c,
            &watch_topology_c,
            &native_watch_c,
            &native_watch_contracts_c,
            &native_watch_latency_c,
            &cache_cancel_c,
            &declined_release_c,
            &handoff_c,
            &bytes_ownership_c,
            &auth_code_names_c,
            &error_code_names_c,
            &stack_async_c,
            &persistence_id_c,
            &checkpoint_message_c,
            &checkpoint_message_cxx17,
            &checkpoint_message_cpp20,
            &cache_watch_sync_c,
            &local_delegate_pinning_c,
            &root_info_for_cached_cpp17,
            &local_delegate_pinning_cxx17,
            &local_delegate_pinning_cpp20,
            &router_collision_c,
            &router_collision_partial_c,
            &router_route_check_threads_c,
            &layer_config_keys_c,
            &stack_build_parked_c,
            &stack_build_parked_cpp,
            &auth_event_stub_c,
            &auth_decoder_plugin_fixture,
            &auth_decoder_plugin_host,
            &plugin_log_host,
            &credential_authority_c,
            &plugin_log_fixture,
            &plugin_metrics_host,
            &plugin_metrics_fixture,
            &plugin_metrics_cpp20,
            &auth_credential_ownership,
            &credential_store_process_driver,
            &sync_wait_race,
            &callback_boundaries,
            &stack_build_abandon_repro,
            &abandon_inner_fixture,
            &two_copy_facade,
            &two_copy_host,
            &two_copy_wrapper_fixture,
            &completeness,
        ])
        .chain(task_drop_sources.iter())
        .chain(header_conformance_c.iter())
        .chain(header_conformance_cpp17.iter())
        .chain(header_conformance_cpp20.iter())
    {
        println!("cargo:rerun-if-changed={}", path.display());
    }
    println!("cargo:rerun-if-env-changed={REQUIRE_CPP20_ENV}");
    println!("cargo:rerun-if-env-changed={REQUIRE_TSAN_ENV}");
    println!("cargo:rerun-if-env-changed={ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN_ENV}");
    println!("cargo:rerun-if-env-changed=GITHUB_ACTIONS");
    println!("cargo:rerun-if-env-changed=CI");
    // Declared unconditionally so `--cfg ovstorage_cpp20` is a known cfg even
    // on the skip path, where it is never emitted.
    println!("cargo::rustc-check-cfg=cfg(ovstorage_cpp20)");
    println!("cargo:rerun-if-changed={}", source_dir.display());
    println!("cargo:rerun-if-changed={}", secret_wipe_c.display());
    println!("cargo:rerun-if-changed={}", include_dir.display());
    // The header-drift test reads the shipped headers to compare their version
    // macros against the workspace release and the plugin ABI.
    println!(
        "cargo:rustc-env=OVSTORAGE_C_SOURCE_INCLUDE_DIR={}",
        include_dir.display()
    );
    // Every gate input under tests/cc, by directory rather than by name.
    //
    // Emitting any rerun-if-changed replaces Cargo's default "rerun when the
    // package changes", so a gate input this script never names is one Cargo
    // never watches: an edit to it leaves the compiled archives stale while a
    // passing `cargo test` certifies the previous mechanism. The named list
    // above has silently lost inputs three times (the `task_drop_*.cpp`
    // sources, `file_url.h`, `windows_posix_compat.h`), so the directory is
    // registered instead — it covers headers, which are inputs no `.file()`
    // call ever mentions, and it covers translation units added later.
    println!(
        "cargo:rerun-if-changed={}",
        manifest_dir.join("tests/cc").display()
    );
    println!(
        "cargo:rerun-if-changed={}",
        source_dir.join("internal.h").display()
    );

    // Emit the C++ archives first so their C ABI and ovstorage API references
    // are resolved by the C archives that follow them on linkers with ordered
    // static archive resolution. -pedantic-errors: see the C conformance pass.
    cpp17_build(&include_dir)
        .flag_if_supported("-pedantic-errors")
        .files(&header_conformance_cpp17)
        .compile("ovstorage_c_source_header_conformance_cpp17");

    // The C++17 wrapper `ovstorage_cxx17.hpp` has no toolchain floor above
    // C++17, so unlike the C++20 coverage below it is never skipped: a
    // wrapper that stops compiling at -std=c++17 fails this build, on MSVC
    // too.
    cpp17_build(&include_dir)
        .flag_if_supported("-pedantic-errors")
        .file(&cxx17_wrapper)
        .compile("ovstorage_c_source_cxx17_wrapper");

    cpp17_build(&include_dir)
        .flag_if_supported("-pedantic-errors")
        .file(&checkpoint_message_cxx17)
        .compile("ovstorage_c_source_checkpoint_message_cxx17");

    // Tri-state C++20 gate, matching this crate's policy elsewhere: `built`
    // compiles and runs the C++20 coverage, `unsupported` skips it on a
    // toolchain below the documented floor, and anything else is a hard
    // failure. Only the capability probe can produce a skip — once it passes,
    // a compile error in any C++20 translation unit below fails the build, so
    // a broken wrapper cannot quietly delete its own coverage.
    let cpp20 = match probe_cpp20(&include_dir) {
        Ok(()) => true,
        Err(diagnostics) => {
            assert!(
                std::env::var(REQUIRE_CPP20_ENV).as_deref() != Ok("1"),
                "{REQUIRE_CPP20_ENV}=1 but this toolchain cannot compile the shipped C++20 \
                 wrapper `ovstorage.hpp` (floor: GCC 13+, Clang 17+, MSVC 19.40+):\n{diagnostics}"
            );
            println!(
                "cargo:warning=this toolchain cannot compile the shipped C++20 wrapper \
                 `ovstorage.hpp` (floor: GCC 13+, Clang 17+, MSVC 19.40+); skipping the C++20 \
                 conformance and round-trip coverage"
            );
            false
        }
    };
    if cpp20 {
        println!("cargo:rustc-cfg=ovstorage_cpp20");
        cpp20_build(&include_dir)
            .flag_if_supported("-pedantic-errors")
            .files(&header_conformance_cpp20)
            .compile("ovstorage_c_source_header_conformance_cpp20");
    }

    if cpp20 {
        cpp20_build(&include_dir)
            .file(&roundtrip_cpp20)
            .compile("ovstorage_c_source_roundtrip_cpp20");

        cpp20_build(&include_dir)
            .file(&etag_strength_abi_cpp20)
            .compile("ovstorage_c_source_etag_strength_abi_cpp20");

        cpp20_build(&include_dir)
            .file(&cache_invalidate_cpp20)
            .compile("ovstorage_c_source_cache_invalidate_cpp20");

        cpp20_build(&include_dir)
            .file(&versioned_address_abi_cpp20)
            .compile("ovstorage_c_source_versioned_address_abi_cpp20");

        cpp20_build(&include_dir)
            .file(&checkpoint_message_cpp20)
            .compile("ovstorage_c_source_checkpoint_message_cpp20");

        c_build(&include_dir)
            .file(&auth_event_stub_c)
            .compile("ovstorage_c_source_auth_event_stub_c");
    }

    c_build(&include_dir)
        .file(&roundtrip_c)
        .compile("ovstorage_c_source_roundtrip_c");

    c_build(&include_dir)
        .file(&auth_decoder_plugin_host)
        .compile("ovstorage_c_source_auth_decoder_plugin_host");

    c_build(&include_dir)
        .file(&plugin_log_host)
        .compile("ovstorage_c_source_plugin_log_host");

    c_build(&include_dir)
        .file(&credential_authority_c)
        .compile("ovstorage_c_source_credential_authority_c");

    c_build(&include_dir)
        .file(&plugin_metrics_host)
        .compile("ovstorage_c_source_plugin_metrics_host");

    build_auth_credential_ownership(&auth_credential_ownership, &include_dir, &source_dir);
    build_credential_store_process_driver(
        &credential_store_process_driver,
        &include_dir,
        &source_files,
    );

    c_build(&include_dir)
        .file(&stack_async_c)
        .compile("ovstorage_c_source_stack_async_c");
    c_build(&include_dir)
        .file(&persistence_id_c)
        .compile("ovstorage_c_source_persistence_id_c");
    c_build(&include_dir)
        .file(&cache_watch_sync_c)
        .compile("ovstorage_c_source_cache_watch_sync_c");
    // The driver first: it calls the C++ mirrors, which call the C API, and
    // a linker that resolves static archives in order needs them that way.
    c_build(&include_dir)
        .file(&local_delegate_pinning_c)
        .compile("ovstorage_c_source_local_delegate_pinning_c");
    cpp17_build(&include_dir)
        .file(&root_info_for_cached_cpp17)
        .compile("ovstorage_c_source_root_info_for_cached_cpp17");
    cpp17_build(&include_dir)
        .file(&local_delegate_pinning_cxx17)
        .compile("ovstorage_c_source_local_delegate_pinning_cxx17");
    if cpp20 {
        cpp20_build(&include_dir)
            .file(&local_delegate_pinning_cpp20)
            .compile("ovstorage_c_source_local_delegate_pinning_cpp20");
    }
    c_build(&include_dir)
        .file(&checkpoint_message_c)
        .compile("ovstorage_c_source_checkpoint_message_c");
    c_build(&include_dir)
        .file(&router_collision_c)
        .compile("ovstorage_c_source_router_collision_c");
    c_build(&include_dir)
        .file(&router_collision_partial_c)
        .compile("ovstorage_c_source_router_collision_partial_c");
    c_build(&include_dir)
        .file(&router_route_check_threads_c)
        .compile("ovstorage_c_source_router_route_check_threads_c");
    c_build(&include_dir)
        .file(&layer_config_keys_c)
        .compile("ovstorage_c_source_layer_config_keys_c");

    c_build(&include_dir)
        .file(&watch_topology_c)
        .compile("ovstorage_c_source_watch_topology_c");

    c_build(&include_dir)
        .file(&watch_push_c)
        .compile("ovstorage_c_source_watch_push_c");

    c_build(&include_dir)
        .file(&native_watch_c)
        .compile("ovstorage_c_source_native_watch_c");

    c_build(&include_dir)
        .file(&native_watch_contracts_c)
        .compile("ovstorage_c_source_native_watch_contracts_c");

    c_build(&include_dir)
        .file(&native_watch_latency_c)
        .compile("ovstorage_c_source_native_watch_latency_c");

    c_build(&include_dir)
        .file(&streams_c)
        .file(&cache_cancel_c)
        .file(&declined_release_c)
        .compile("ovstorage_c_source_streams_c");

    c_build(&include_dir)
        .file(&handoff_c)
        .compile("ovstorage_c_source_handoff_c");

    c_build(&include_dir)
        .file(&bytes_ownership_c)
        .compile("ovstorage_c_source_bytes_ownership_c");

    c_build(&include_dir)
        .file(&auth_code_names_c)
        .compile("ovstorage_c_source_auth_code_names_c");

    c_build(&include_dir)
        .file(&error_code_names_c)
        .compile("ovstorage_c_source_error_code_names_c");

    if cpp20 {
        build_task_drop_repros(&manifest_dir, &include_dir);
    }

    // Parked-discovery and plugin-inspect need a dynamically loaded fixture.
    // Their drivers call `dlopen`/`dlsym` directly rather than going through
    // the shipped loader in plat.c; on Windows `windows_posix_compat.h`
    // defines those names over LoadLibraryW / GetProcAddress. So the dlopen
    // spelling in these TUs is a portable shim, not a POSIX-only contract,
    // and they are not gated on `target_is_unix`.
    if cpp20 {
        // The parked-discovery driver links the C ABI directly, exactly
        // like its C sibling, so it drives the shipped wrapper over the
        // shipped C sources. It needs no dlopen of a host library — only
        // of the Rust parking fixture, whose path roundtrip.rs supplies.
        cpp20_build(&include_dir)
            .file(&stack_build_parked_cpp)
            .compile("ovstorage_c_source_stack_build_parked_cpp");
    }

    c_build(&include_dir)
        .file(&stack_build_parked_c)
        .compile("ovstorage_c_source_stack_build_parked_c");

    build_two_copy_harness(&manifest_dir, &include_dir, &source_files);
    build_mapped_read(&manifest_dir, &include_dir, &source_files);
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        build_two_copy_watch_windows(&manifest_dir, &include_dir, &source_files);
    }
    if target_is_unix {
        c_build(&include_dir)
            .file(&two_copy_facade)
            .file(&two_copy_host)
            .compile("ovstorage_c_source_two_copy_host");
        build_abandon_repro(&manifest_dir, &include_dir, &source_files);
        build_bytes_ownership_asan(&manifest_dir, &include_dir, &source_files);
        build_plugin_metrics_sanitized(&manifest_dir, &include_dir, &source_files);
        build_runtime_suite_tsan(&manifest_dir, &include_dir, &source_files);
        build_cxx17_noexcept(&manifest_dir, &include_dir, &source_files);
        build_two_copy_cxx17(&manifest_dir, &include_dir, &source_files);
        build_two_copy(&manifest_dir, &include_dir, &source_files);
        if cpp20 {
            // Before the sync_wait regression, because its verdict decides how
            // that one is built: a toolchain that races every coroutine frame
            // makes any TSan report from an awaiting coroutine ambiguous.
            let coro_frames = build_coroutine_frame_probe(&manifest_dir);
            build_sync_wait_race(&manifest_dir, &include_dir, coro_frames);
        }
    }

    {
        let fixture_name = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            "libovstorage_c_source_inspect_fixture.dylib"
        } else if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            "ovstorage_c_source_inspect_fixture.dll"
        } else {
            "libovstorage_c_source_inspect_fixture.so"
        };
        let fixture = out_dir().join(fixture_name);
        compile_inspect_fixture(&include_dir, &streams_c, &fixture);
        println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_INSPECT_FIXTURE={}",
            fixture.display()
        );
    }

    {
        let fixture_name = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            "libovstorage_c_source_plugin_log_fixture.dylib"
        } else if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            "ovstorage_c_source_plugin_log_fixture.dll"
        } else {
            "libovstorage_c_source_plugin_log_fixture.so"
        };
        let fixture = out_dir().join(fixture_name);
        compile_plugin_fixture(
            &include_dir,
            &plugin_log_fixture,
            &fixture,
            "plugin_log_fixture",
        );
        println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_PLUGIN_LOG_FIXTURE={}",
            fixture.display()
        );
    }

    {
        let fixture_name = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            "libovstorage_c_source_plugin_metrics_fixture.dylib"
        } else if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            "ovstorage_c_source_plugin_metrics_fixture.dll"
        } else {
            "libovstorage_c_source_plugin_metrics_fixture.so"
        };
        let fixture = out_dir().join(fixture_name);
        compile_plugin_fixture(
            &include_dir,
            &plugin_metrics_fixture,
            &fixture,
            "plugin_metrics_fixture",
        );
        println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_PLUGIN_METRICS_FIXTURE={}",
            fixture.display()
        );
    }

    {
        let fixture_name = if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            "libovstorage_plugin_c_auth_decoder_fixture.dylib"
        } else if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            "ovstorage_plugin_c_auth_decoder_fixture.dll"
        } else {
            "libovstorage_plugin_c_auth_decoder_fixture.so"
        };
        let fixture = out_dir().join(fixture_name);
        compile_auth_decoder_plugin_fixture(
            &include_dir,
            &auth_decoder_plugin_fixture,
            &source_dir,
            &fixture,
        );
        println!(
            "cargo:rustc-env=OVSTORAGE_C_AUTH_DECODER_PLUGIN_FIXTURE={}",
            fixture.display()
        );
    }

    // The conformance TUs additionally compile under -pedantic-errors: the
    // EffectivePermissions empty-initializer regression this gate pins is a
    // -Wpedantic-only diagnostic, invisible to plain -Wall -Wextra -Werror.
    c_build(&include_dir)
        .flag_if_supported("-pedantic-errors")
        .files(&header_conformance_c)
        .compile("ovstorage_c_source_header_conformance_c");

    // completeness.c is an executable-style TU. Rename its main function and
    // call it from Rust so the linker must retain all frozen API relocations.
    // Portable: the wipe primitive needs no Stack, runtime, or filesystem.
    c_build(&include_dir)
        .file(&secret_wipe_c)
        .compile("ovstorage_c_source_secret_wipe_c");

    c_build(&include_dir)
        .define("main", Some("ovstorage_c_source_completeness"))
        .file(&completeness)
        .compile("ovstorage_c_source_completeness");

    if cpp20 {
        cpp20_build(&include_dir)
            .file(&plugin_metrics_cpp20)
            .compile("ovstorage_c_source_plugin_metrics_cpp20");
    }

    // Build the runtime without aliases. The default-mode header probes
    // still link against this archive to exercise both caller spellings.
    c_build(&include_dir)
        .define("OVSTORAGE_NO_ORIGINAL_NAMES", Some("1"))
        .define("OVC_DISPATCH_TEST_PAYLOAD_BUFFERS", None)
        .files(source_files)
        .compile("ovstorage_c_source");

    // Emitted last: it links the archive the call above just produced.
    if target_is_unix && cpp20 {
        build_callback_boundaries(&callback_boundaries, &include_dir);
    }

    if target_is_unix {
        // Keep these explicit, matching Makefile.example on systems where
        // pthread and the dynamic loader are not part of libc.
        println!("cargo:rustc-link-lib=pthread");
        println!("cargo:rustc-link-lib=dl");
    }
}

/// A function returning the `OvStoragePlugin_StreamStep` enum assigned to an
/// ABI `next_fn` whose function returns `uint32_t`: the assignment MSVC
/// rejects as C4133 and clang as `-Wincompatible-function-pointer-types-strict`,
/// while gcc finds the two function types compatible.
const ENUM_RETURN_MISMATCH: &str = "#include \"ovstorage_plugin.h\"\n\
static OvStoragePlugin_StreamStep step(void *state,\n\
    OvStoragePlugin_BackendChangeEvent *item, OvStoragePlugin_Error *error)\n\
{ (void)state; (void)item; (void)error; return OvStoragePlugin_StreamStep_Ended; }\n\
void install(OvStoragePlugin_BackendChangeNextFn *slot);\n\
void install(OvStoragePlugin_BackendChangeNextFn *slot) { *slot = step; }\n";

/// The same assignment with a mismatched parameter type instead, which every
/// supported compiler rejects as incompatible pointer types.
const PARAMETER_MISMATCH: &str = "#include \"ovstorage_plugin.h\"\n\
static uint32_t step(void *state,\n\
    OvStoragePlugin_AuthEvent *item, OvStoragePlugin_Error *error)\n\
{ (void)state; (void)item; (void)error; return 0; }\n\
void install(OvStoragePlugin_BackendChangeNextFn *slot);\n\
void install(OvStoragePlugin_BackendChangeNextFn *slot) { *slot = step; }\n";

/// The C build rejects the type mismatches `C_TYPE_MISMATCH_ERRORS` and
/// `CLANG_C_TYPE_MISMATCH_ERRORS` are there for, checked with the compiler
/// and flags `c_build` gives every C TU: the parameter variant on gcc and
/// clang, and the enum-return variant on clang as well. A clean build alone
/// proves neither, since it passes whether a flag is in effect or not, and
/// `flag_if_supported` drops a flag whose probe compile printed anything.
/// MSVC is not checked here: its `/W4 /WX` build is the reference the flags
/// mirror.
fn assert_c_type_mismatches_rejected(include_dir: &Path) {
    if target_is_msvc() {
        return;
    }
    let tool = c_build(include_dir).get_compiler();
    let probe_dir = out_dir().join("c_type_mismatch_probe");
    fs::create_dir_all(&probe_dir)
        .unwrap_or_else(|error| panic!("failed to create {}: {error}", probe_dir.display()));
    let rejects = |name: &str, body: &str| -> bool {
        let source = probe_dir.join(name);
        fs::write(&source, body)
            .unwrap_or_else(|error| panic!("failed to write {}: {error}", source.display()));
        let output = tool
            .to_command()
            .arg("-fsyntax-only")
            .arg(&source)
            .output()
            .unwrap_or_else(|error| panic!("failed to run the C compiler on {name}: {error}"));
        !output.status.success()
    };
    assert!(
        rejects("parameter_mismatch.c", PARAMETER_MISMATCH),
        "the C build accepts a function pointer assigned across parameter types; \
         C_TYPE_MISMATCH_ERRORS is not in effect for {}",
        tool.path().display()
    );
    if tool.is_like_clang() {
        assert!(
            rejects("enum_return_mismatch.c", ENUM_RETURN_MISMATCH),
            "the C build accepts an enum-returning function assigned to a uint32_t-returning \
             ABI pointer, which MSVC rejects as C4133; \
             -Werror=incompatible-function-pointer-types-strict is not in effect for {} \
             (it needs clang 16 or later)",
            tool.path().display()
        );
    }
}

fn out_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("OUT_DIR").expect("OUT_DIR is set by Cargo"))
}

/// Build the pure-C AuthCredential codec with an accounting allocator.
///
/// This is a standalone executable because the regular round-trip archive also
/// contains the production ABI allocator. Keeping the accounting allocator in
/// its own process lets the test prove exact balance for every nested decoder
/// allocation without interposing on unrelated, concurrently running tests.
fn build_auth_credential_ownership(source: &Path, include_dir: &Path, source_dir: &Path) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_AUTH_OWNERSHIP_STATUS=skipped");
        return;
    }

    let output_dir = out_dir();
    let binary = output_dir.join(
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            "auth_credential_ownership.exe"
        } else {
            "auth_credential_ownership"
        },
    );
    let codec = source_dir.join("auth_credential.c");
    let utf8 = source_dir.join("utf8.c");
    let plugin_values = source_dir.join("plugin_values.c");
    let tool = c_build(include_dir).get_compiler();
    let mut command = tool.to_command();

    if target_is_msvc() {
        command
            .current_dir(&output_dir)
            .arg("/std:c11")
            .arg("/W4")
            .arg("/WX")
            .arg(format!("/I{}", include_dir.display()))
            .arg(&codec)
            .arg(&utf8)
            .arg(&plugin_values)
            .arg(source)
            .arg(format!("/Fe:{}", binary.display()));
    } else {
        command
            .arg("-std=c99")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(format!("-I{}", include_dir.display()))
            .arg(&codec)
            .arg(&utf8)
            .arg(&plugin_values)
            .arg(source)
            .arg("-o")
            .arg(&binary);
    }

    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_AUTH_OWNERSHIP_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_AUTH_OWNERSHIP_BIN={}",
                binary.display()
            );
        }
        result => println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_AUTH_OWNERSHIP_STATUS=failed:\
             AuthCredential ownership driver did not build ({result:?})"
        ),
    }
}

/// Build the complete standalone C host plus its cross-process credential
/// store driver. A native executable is required because Rust launches it in
/// fresh and concurrent processes; cross builds report the conventional skip.
fn build_credential_store_process_driver(
    source: &Path,
    include_dir: &Path,
    source_files: &[PathBuf],
) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_CRED_STORE_STATUS=skipped");
        return;
    }

    let output_dir = out_dir();
    let binary = output_dir.join(
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
            "credential_store_process.exe"
        } else {
            "credential_store_process"
        },
    );
    let tool = c_build(include_dir).get_compiler();
    let mut command = tool.to_command();

    if target_is_msvc() {
        command
            .current_dir(&output_dir)
            .arg("/std:c11")
            .arg("/W4")
            .arg("/WX")
            .arg(format!("/I{}", include_dir.display()))
            .args(source_files)
            .arg(source)
            .arg(format!("/Fe:{}", binary.display()));
    } else {
        command
            .arg("-std=c99")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror");
        if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
            command
                .arg("-D_POSIX_C_SOURCE=200809L")
                .arg("-D_XOPEN_SOURCE=700")
                .arg("-D_FILE_OFFSET_BITS=64");
        }
        command
            .arg(format!("-I{}", include_dir.display()))
            .args(source_files)
            .arg(source)
            .arg("-o")
            .arg(&binary);
        if std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix") {
            command.arg("-lpthread").arg("-ldl");
        }
    }

    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_CRED_STORE_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_CRED_STORE_BIN={}",
                binary.display()
            );
        }
        result => println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_CRED_STORE_STATUS=failed:\
             credential-store process driver did not build ({result:?})"
        ),
    }
}

/// Build an independent runtime copy and the wrapper lifetime fixture.
/// Native Unix builds must report a failed compile or link to the test.
fn build_two_copy_harness(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    let target_is_unix = std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix");
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if !target_is_unix || host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=skipped");
        return;
    }

    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let extension = if target_os == "macos" { "dylib" } else { "so" };
    let output_dir = out_dir();
    let runtime = output_dir.join(format!("libovstorage_c_source_two_copy.{extension}"));
    let fixture = output_dir.join(format!(
        "libovstorage_c_source_two_copy_wrapper.{extension}"
    ));
    let tool = c_build(include_dir).get_compiler();
    let common = |command: &mut std::process::Command| {
        command
            .arg("-std=c99")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-fPIC")
            .arg("-shared")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg("-I")
            .arg(include_dir);
        if target_os == "macos" {
            command.arg("-Wl,-undefined,error");
        }
    };

    let mut runtime_command = tool.to_command();
    common(&mut runtime_command);
    runtime_command
        .arg("-pthread")
        .arg(manifest_dir.join("tests/cc/two_copy_facade.c"))
        .args(source_files)
        .arg("-o")
        .arg(&runtime);
    if target_os != "macos" {
        runtime_command.arg("-ldl");
    }
    if target_os == "linux" {
        runtime_command.arg("-Wl,-Bsymbolic");
    }
    match runtime_command.status() {
        Ok(status) if status.success() => {}
        result => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=failed:\
                 runtime copy B did not build ({result:?})"
            );
            return;
        }
    }

    // The default vtables include the pull-to-push watch bridge, whose stream
    // and cancellation helpers use runtime workers and platform support.
    let mut fixture_command = tool.to_command();
    common(&mut fixture_command);
    fixture_command
        .arg("-pthread")
        .arg(manifest_dir.join("tests/cc/two_copy_wrapper_fixture.c"));
    for name in [
        "vtables.c",
        "plugin_values.c",
        "streams.c",
        "cancel.c",
        "runtime.c",
        "plat.c",
    ] {
        let Some(path) = source_files
            .iter()
            .find(|path| path.file_name() == Some(OsStr::new(name)))
        else {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=failed:\
                 {name} missing from the pure-C source set"
            );
            return;
        };
        fixture_command.arg(path);
    }
    fixture_command.arg("-o").arg(&fixture);
    if target_os != "macos" {
        fixture_command.arg("-ldl");
    }
    match fixture_command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_RUNTIME={}",
                runtime.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_WRAPPER_FIXTURE={}",
                fixture.display()
            );
        }
        result => println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=failed:\
             two_copy_wrapper_fixture.c did not build ({result:?})"
        ),
    }
}

/// Build the build-abandon regression as a standalone executable in `OUT_DIR`,
/// with AddressSanitizer when the toolchain supports it, and hand its path plus
/// whether ASan is active to the Rust tests via `rustc-env`.
///
/// It is an executable rather than another linked-in TU because the behaviour
/// it pins is "the build thread gets out of a slot a Layer never completes":
/// the failure mode is a hang, so the harness runs it under a timeout in its
/// own process. ASan matters because the completion state behind that slot is
/// reference-counted across two threads that may release it in either order.
///
/// It needs a companion plugin cdylib, built here too: only a genuinely loaded
/// plugin has a registration whose release is observable, which is what pins
/// that an abandoned subtree keeps every plugin behind it alive.
///
/// `..._STATUS` is always emitted and decides what the Rust test does. Only a
/// non-native build reports `skipped`; a compile or link failure reports
/// `failed`, which the test turns into a panic, so a broken fixture cannot
/// quietly remove the whole regression.
fn build_abandon_repro(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_STATUS=skipped");
        return;
    }
    let out_dir = out_dir();
    let source = manifest_dir.join("tests/cc/stack_build_abandon_repro.c");
    let fixture_source = manifest_dir.join("tests/cc/abandon_inner_fixture.c");
    let binary = out_dir.join("stack_build_abandon_repro");
    let fixture = out_dir.join(
        if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
            "libovstorage_c_source_abandon_inner.dylib"
        } else {
            "libovstorage_c_source_abandon_inner.so"
        },
    );
    let tool = c_build(include_dir).get_compiler();
    let asan = probe_asan(&tool, &out_dir, "asan_c", ProbeLang::C);
    // ASan linking and ASan's LEAK half reporting are different questions, and
    // the repro asserts on both a use-after-free and a leak. Only the first is
    // a build-time fact; the self-check below is built here and RUN by the
    // test, so a cached build cannot answer a question about the current host.
    let leak_self_check = asan
        .then(|| build_leak_self_check(&tool, &out_dir, "abandon_repro"))
        .flatten();

    let common = |command: &mut std::process::Command| {
        command
            .arg("-std=c99")
            .arg("-O1")
            .arg("-g")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg(format!("-I{}", include_dir.display()));
        if asan {
            command
                .arg("-fsanitize=address")
                .arg("-fno-omit-frame-pointer");
        }
    };

    // The companion owns the default Layer vtable, its request releases, and
    // the pull-to-push watch bridge with cancellation, runtime and platform
    // support.
    // plat.c supplies the fixture's POSIX malloc/free ABI allocator, so ASan
    // observes the request and plugin-state allocations in this loaded image.
    const FIXTURE_SOURCES: [&str; 6] = [
        "vtables.c",
        "plugin_values.c",
        "streams.c",
        "cancel.c",
        "runtime.c",
        "plat.c",
    ];
    let mut fixture_sources = Vec::new();
    for name in FIXTURE_SOURCES {
        let Some(path) = source_files
            .iter()
            .find(|path| path.file_name() == Some(OsStr::new(name)))
        else {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_STATUS=failed:\
                 {name} missing from the pure-C source set"
            );
            return;
        };
        fixture_sources.push(path);
    }
    let mut fixture_command = tool.to_command();
    common(&mut fixture_command);
    fixture_command
        .arg("-pthread")
        .arg("-fPIC")
        .arg("-shared")
        .arg(&fixture_source)
        .args(&fixture_sources)
        // No `-Wl,--no-undefined` here, deliberately. It would turn a missing
        // source into a link error rather than a `dlopen` failure, which reads
        // better -- but this is a `-shared` link that also carries
        // `-fsanitize=address` whenever the ASan probe succeeds, and clang does
        // not link the ASan runtime into shared objects. The `__asan_*`
        // references are legitimately unresolved until the host loads this, so
        // the flag fails the link on clang, and therefore on macOS where it is
        // the only compiler. gcc happens to pass only because it links
        // `libasan.so` and satisfies them from there.
        //
        // The failure it would have improved on is already loud: `dlopen`
        // names the undefined symbol and the test turns that into a panic.
        .arg("-o")
        .arg(&fixture);
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        fixture_command.arg("-ldl");
    }
    match fixture_command.status() {
        Ok(status) if status.success() => {}
        result => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_STATUS=failed:\
                 abandon_inner_fixture.c did not build ({result:?})"
            );
            return;
        }
    }

    let mut command = tool.to_command();
    common(&mut command);
    command.arg("-pthread").arg(&source).args(source_files);
    command.arg("-o").arg(&binary).arg("-ldl");
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_BIN={}",
                binary.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_FIXTURE={}",
                fixture.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_ASAN={}",
                if asan { "1" } else { "0" }
            );
            // Absent when ASan is unavailable or the probe would not compile;
            // the test treats absence as "cannot demonstrate leak detection".
            if let Some(probe) = &leak_self_check {
                println!(
                    "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_LEAK_PROBE={}",
                    probe.display()
                );
            }
        }
        result => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_ABANDON_REPRO_STATUS=failed:\
                 stack_build_abandon_repro.c did not build ({result:?})"
            );
        }
    }
}

/// Build the bytes ownership contract with the C host under AddressSanitizer.
/// Only non-native builds skip; compile and link failures reach the Rust test
/// through `..._STATUS` so they cannot silently disable coverage.
fn build_bytes_ownership_asan(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_BYTES_OWNERSHIP_STATUS=skipped");
        return;
    }
    let out_dir = out_dir();
    let source = manifest_dir.join("tests/cc/bytes_ownership_c.c");
    let binary = out_dir.join("bytes_ownership_c");
    let tool = c_build(include_dir).get_compiler();
    let asan = probe_asan(&tool, &out_dir, "asan_bytes_ownership_c", ProbeLang::C);

    let mut command = tool.to_command();
    command
        .arg("-std=c99")
        .arg("-O1")
        .arg("-g")
        .arg("-DOVC_BYTES_OWNERSHIP_MAIN")
        .arg("-DOVC_DISPATCH_TEST_PAYLOAD_BUFFERS")
        .arg("-D_POSIX_C_SOURCE=200809L")
        .arg("-D_XOPEN_SOURCE=700")
        .arg("-D_FILE_OFFSET_BITS=64")
        .arg(format!("-I{}", include_dir.display()));
    if asan {
        command
            .arg("-fsanitize=address")
            .arg("-fno-omit-frame-pointer");
    }
    command
        .arg("-pthread")
        .arg(&source)
        .args(source_files)
        .arg("-o")
        .arg(&binary)
        .arg("-ldl");
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_BYTES_OWNERSHIP_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_BYTES_OWNERSHIP_BIN={}",
                binary.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_BYTES_OWNERSHIP_ASAN={}",
                if asan { "1" } else { "0" }
            );
        }
        result => println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_BYTES_OWNERSHIP_STATUS=failed:\
             bytes_ownership_c.c did not build ({result:?})"
        ),
    }
}

/// Build standalone plugin metrics contracts so the entire C runtime is
/// instrumented. Compile failures are reported to the Rust test as failures.
fn build_plugin_metrics_sanitized(
    manifest_dir: &Path,
    include_dir: &Path,
    source_files: &[PathBuf],
) {
    const PREFIX: &str = "OVSTORAGE_C_SOURCE_PLUGIN_METRICS_SAN";
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env={PREFIX}_STATUS=skipped");
        return;
    }
    let out_dir = out_dir();
    let source = manifest_dir.join("tests/cc/plugin_metrics_host.c");
    let tool = c_build(include_dir).get_compiler();
    let asan = probe_asan(&tool, &out_dir, "asan_plugin_metrics_c", ProbeLang::C);
    let tsan = probe_sanitizer(
        &tool,
        &out_dir,
        "tsan_plugin_metrics_c",
        ProbeLang::C,
        "-fsanitize=thread",
    );

    // Always produce the ASan-named contract binary, reporting instrumentation
    // via ASAN=0/1. TSan has no uninstrumented fallback when its probe fails.
    for (name, enabled, flag) in [
        ("asan", asan, "-fsanitize=address"),
        ("tsan", tsan, "-fsanitize=thread"),
    ] {
        if name == "tsan" && !enabled {
            continue;
        }
        let binary = out_dir.join(format!("plugin_metrics_{name}"));
        let mut command = tool.to_command();
        command
            .arg("-std=c99")
            .arg("-O1")
            .arg("-g")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-DOVC_PLUGIN_METRICS_MAIN")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg(format!("-I{}", include_dir.display()));
        if enabled {
            command.arg(flag).arg("-fno-omit-frame-pointer");
        }
        command
            .arg("-pthread")
            .arg(&source)
            .args(source_files)
            .arg("-o")
            .arg(&binary)
            .arg("-ldl");
        match command.status() {
            Ok(status) if status.success() => println!(
                "cargo:rustc-env={PREFIX}_{}_BIN={}",
                name.to_uppercase(),
                binary.display()
            ),
            result => {
                println!(
                    "cargo:rustc-env={PREFIX}_STATUS=failed:\
                     plugin_metrics_{name} did not build ({result:?})"
                );
                return;
            }
        }
    }
    println!(
        "cargo:rustc-env={PREFIX}_ASAN={}",
        if asan { "1" } else { "0" }
    );
    println!("cargo:rustc-env={PREFIX}_STATUS=built");
}

fn build_runtime_suite_tsan(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    const PREFIX: &str = "OVSTORAGE_C_SOURCE_RUNTIME_SUITE_TSAN";
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env={PREFIX}_STATUS=skipped");
        return;
    }

    let out_dir = out_dir();
    let tool = c_build(include_dir).get_compiler();
    if !probe_sanitizer(
        &tool,
        &out_dir,
        "tsan_runtime_suite",
        ProbeLang::C,
        "-fsanitize=thread",
    ) {
        println!("cargo:rustc-env={PREFIX}_STATUS=probe-failed");
        return;
    }

    let binary = out_dir.join("runtime_suite_tsan");
    let result = tool
        .to_command()
        .current_dir(manifest_dir)
        .args([
            "-std=c99",
            "-O1",
            "-g",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-DOVC_RUNTIME_TEST_MAIN",
            "-D_POSIX_C_SOURCE=200809L",
            "-D_XOPEN_SOURCE=700",
            "-D_FILE_OFFSET_BITS=64",
            "-fsanitize=thread",
            "-fno-omit-frame-pointer",
            "-pthread",
        ])
        .arg("-I")
        .arg(include_dir)
        .args(source_files)
        .arg("-o")
        .arg(&binary)
        .arg("-ldl")
        .status();
    match result {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env={PREFIX}_BIN={}", binary.display());
            println!("cargo:rustc-env={PREFIX}_STATUS=built");
        }
        result => println!(
            "cargo:rustc-env={PREFIX}_STATUS=failed:runtime_suite_tsan did not build ({result:?})"
        ),
    }
}

/// Build the mapped whole-object read contract (`tests/cc/mapped_read_c.c`)
/// as a standalone executable over the whole `src/` set, compiled with
/// `OVC_MAPPED_READ_TEST_HOOKS` (the driver supplies the hook) and, where the
/// probe passes, AddressSanitizer (and LeakSanitizer, except on MSVC).
/// `mapped_read.rs` runs one scenario per process, so each gets its own
/// environment switches and its own sanitizer verdict.
///
/// Native Linux and Windows builds only: the driver names the file behind a
/// buffer from `/proc/self/maps` or `GetMappedFileNameW`. Other targets report
/// `skipped`; a compile or link failure reports `failed:<reason>`, which the
/// Rust test turns into a panic.
fn build_mapped_read(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if host.is_empty() || host != target || !matches!(target_os.as_str(), "linux" | "windows") {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_STATUS=skipped");
        return;
    }
    let out_dir = out_dir();
    let source = manifest_dir.join("tests/cc/mapped_read_c.c");
    let binary = out_dir.join(if target_os == "windows" {
        "mapped_read_c.exe"
    } else {
        "mapped_read_c"
    });
    let tool = c_build(include_dir).get_compiler();
    let mut command = tool.to_command();
    let asan = probe_asan(&tool, &out_dir, "asan_mapped_read_c", ProbeLang::C);
    let mut leak_self_check = None;

    if target_is_msvc() {
        // MSVC's AddressSanitizer catches a use after unmap; it has no leak
        // detector, so the leak half is the Linux build's. Objects go to their
        // own directory: other drivers compile the same sources into OUT_DIR
        // without the hook.
        let objects = out_dir.join("mapped_read_obj");
        if let Err(error) = fs::create_dir_all(&objects) {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_STATUS=failed:\
                 cannot create {} ({error})",
                objects.display()
            );
            return;
        }
        command
            .current_dir(&out_dir)
            .arg("/std:c11")
            .arg("/W4")
            .arg("/WX")
            .arg("/MD")
            .arg("/Zi")
            .arg("/DOVC_MAPPED_READ_TEST_HOOKS");
        if asan {
            command.arg("/fsanitize=address");
        }
        command
            .arg(format!(
                "/Fo{}{}",
                objects.display(),
                std::path::MAIN_SEPARATOR
            ))
            .arg(format!(
                "/Fd{}",
                out_dir.join("mapped_read_c.pdb").display()
            ))
            .arg(format!("/I{}", include_dir.display()))
            .args(source_files)
            .arg(&source)
            .arg(format!("/Fe:{}", binary.display()));
    } else {
        leak_self_check = asan
            .then(|| build_leak_self_check(&tool, &out_dir, "mapped_read"))
            .flatten();
        command
            .arg("-std=c99")
            .arg("-O1")
            .arg("-g")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-DOVC_MAPPED_READ_TEST_HOOKS")
            .arg(format!("-I{}", include_dir.display()));
        if target_os != "windows" {
            command
                .arg("-D_POSIX_C_SOURCE=200809L")
                .arg("-D_XOPEN_SOURCE=700")
                .arg("-D_FILE_OFFSET_BITS=64")
                .arg("-pthread");
        }
        if asan {
            command
                .arg("-fsanitize=address")
                .arg("-fno-omit-frame-pointer");
        }
        command
            .arg(&source)
            .args(source_files)
            .arg("-o")
            .arg(&binary);
        if target_os == "windows" {
            command.args(["-lpsapi", "-ladvapi32", "-lbcrypt", "-lws2_32"]);
        } else {
            command.arg("-ldl");
        }
    }
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_BIN={}",
                binary.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_ASAN={}",
                if asan { "1" } else { "0" }
            );
            // Absent when ASan is unavailable or the probe would not compile;
            // the test treats absence as "cannot demonstrate leak detection".
            if let Some(probe) = &leak_self_check {
                println!(
                    "cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_LEAK_PROBE={}",
                    probe.display()
                );
            }
        }
        result => println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_MAPPED_READ_STATUS=failed:\
             mapped_read_c.c did not build ({result:?})"
        ),
    }
}

/// Build the two-copy embedding regression: the whole `src/` set compiled
/// twice, into two `-fvisibility=hidden` shared libraries (copy A and copy B),
/// with a prefixed shim re-exporting a handful of `a_*` / `b_*` entries from
/// each, and a driver linked against both.
///
/// This pins the supported Kit-111 arrangement — several independently
/// compiled copies of the C runtime in one process, sharing a Stack only
/// through `ovstorage_export_handle` / `ovstorage_import_handle`. Hidden
/// visibility keeps every `ovstorage_*` / `ovc_*` symbol private to its image,
/// so the copies never interpose; the Rust harness additionally checks that
/// with `nm`. It is a standalone executable, like the abandon repro, because
/// it links two shared objects the cc-test crate does not otherwise produce and
/// is run under AddressSanitizer in its own process.
///
/// Linux-only for now: hidden-visibility re-export and the two-`.so` link are
/// what the acceptance covers, and other targets report the conventional skip
/// through `..._STATUS` until they grow an equivalent. A compile or link
/// failure reports `failed:<reason>`, which the Rust test turns into a panic,
/// so a broken fixture cannot quietly delete the regression.
fn build_two_copy(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=skipped");
        return;
    }
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux") {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=skipped");
        return;
    }

    let out_dir = out_dir();
    let shim = manifest_dir.join("tests/cc/two_copy_shim.c");
    let driver = manifest_dir.join("tests/cc/two_copy_main.c");
    let lib_a = out_dir.join("libovstorage_two_copy_a.so");
    let lib_b = out_dir.join("libovstorage_two_copy_b.so");
    let binary = out_dir.join("two_copy");
    let tool = c_build(include_dir).get_compiler();
    let asan = probe_asan(&tool, &out_dir, "asan_two_copy_c", ProbeLang::C);

    let common = |command: &mut std::process::Command| {
        command
            .arg("-std=c99")
            .arg("-O1")
            .arg("-g")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg(format!("-I{}", include_dir.display()));
        if asan {
            command
                .arg("-fsanitize=address")
                .arg("-fno-omit-frame-pointer");
        }
    };

    // One -fvisibility=hidden shared library per copy. The prefix define is
    // harmless to the src TUs (only the shim reads it), and the shim's
    // default-visibility attributes re-export exactly the `<prefix>_*` surface.
    for (prefix, lib) in [("a", &lib_a), ("b", &lib_b)] {
        let mut command = tool.to_command();
        common(&mut command);
        command
            .arg("-fPIC")
            .arg("-shared")
            .arg("-fvisibility=hidden")
            .arg(format!("-DOVC_TWO_COPY_PREFIX={prefix}"))
            .args(source_files)
            .arg(&shim)
            .arg(manifest_dir.join("tests/cc/watch_topology_c.c"))
            .arg("-o")
            .arg(lib)
            .arg("-lpthread")
            .arg("-ldl");
        match command.status() {
            Ok(status) if status.success() => {}
            result => {
                println!(
                    "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=failed:\
                     copy {prefix} shared library did not build ({result:?})"
                );
                return;
            }
        }
    }

    // The driver names only the `a_*` / `b_*` shim entries; each resolves from
    // its own library. `-rpath` lets the executable find both at run time
    // without the harness pinning `LD_LIBRARY_PATH`.
    let mut command = tool.to_command();
    common(&mut command);
    command
        .arg(&driver)
        .arg(&lib_a)
        .arg(&lib_b)
        .arg("-o")
        .arg(&binary)
        .arg(format!("-Wl,-rpath,{}", out_dir.display()))
        .arg("-lpthread")
        .arg("-ldl");
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_BIN={}",
                binary.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_LIB_A={}",
                lib_a.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_LIB_B={}",
                lib_b.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_ASAN={}",
                if asan { "1" } else { "0" }
            );
        }
        result => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_STATUS=failed:\
                 two-copy driver did not link ({result:?})"
            );
        }
    }
}

/// Build independent Windows runtime DLLs and the shared watch driver. The
/// import libraries name only a_* / b_* exports, so runtime globals stay local
/// to each DLL just as hidden visibility keeps the Linux copies independent.
fn build_two_copy_watch_windows(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_WATCH_STATUS=skipped");
        return;
    }
    let output = out_dir();
    let shim = manifest_dir.join("tests/cc/two_copy_shim.c");
    let driver = manifest_dir.join("tests/cc/two_copy_main.c");
    let topology = manifest_dir.join("tests/cc/watch_topology_c.c");
    for source in [&shim, &driver] {
        println!("cargo:rerun-if-changed={}", source.display());
    }
    let tool = c_build(include_dir).get_compiler();
    let msvc = target_is_msvc();
    let import_libraries = ["a", "b"].map(|prefix| {
        output.join(if msvc {
            format!("ovstorage_two_copy_{prefix}.lib")
        } else {
            format!("libovstorage_two_copy_{prefix}.dll.a")
        })
    });
    for (prefix, import_library) in ["a", "b"].into_iter().zip(&import_libraries) {
        let objects = output.join(format!("two_copy_watch_{prefix}"));
        fs::create_dir_all(&objects).expect("create two-copy DLL object directory");
        let library = output.join(format!("ovstorage_two_copy_{prefix}.dll"));
        let mut command = tool.to_command();
        command.current_dir(&objects);
        if msvc {
            command
                .args(["/nologo", "/std:c11", "/W4", "/WX", "/LD"])
                .arg(format!("/I{}", include_dir.display()))
                .arg(format!("/DOVC_TWO_COPY_PREFIX={prefix}"))
                .args(source_files)
                .arg(&shim)
                .arg(&topology)
                .arg(format!("/Fe:{}", library.display()))
                .arg("/link")
                .arg(format!("/IMPLIB:{}", import_library.display()));
        } else {
            command
                .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-shared"])
                .arg(format!("-I{}", include_dir.display()))
                .arg(format!("-DOVC_TWO_COPY_PREFIX={prefix}"))
                .args(source_files)
                .arg(&shim)
                .arg(&topology)
                .arg("-o")
                .arg(&library)
                .arg(format!("-Wl,--out-implib,{}", import_library.display()));
        }
        let status = command.status().expect("compile two-copy watch DLL");
        assert!(status.success(), "copy {prefix} DLL build failed: {status}");
    }
    let binary = output.join("two_copy_watch.exe");
    let mut command = tool.to_command();
    command.current_dir(&output);
    if msvc {
        command
            .args(["/nologo", "/std:c11", "/W4", "/WX"])
            .arg(format!("/I{}", include_dir.display()))
            .arg(&driver)
            .args(&import_libraries)
            .arg(format!("/Fe:{}", binary.display()));
    } else {
        command
            .args(["-std=c99", "-Wall", "-Wextra", "-Werror", "-municode"])
            .arg(format!("-I{}", include_dir.display()))
            .arg(&driver)
            .args(&import_libraries)
            .arg("-o")
            .arg(&binary);
    }
    let status = command.status().expect("link two-copy watch driver");
    assert!(status.success(), "two-copy watch driver failed: {status}");
    println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_WATCH_STATUS=built");
    println!(
        "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_WATCH_BIN={}",
        binary.display()
    );
}

/// Build the C++17 wrapper contract (`tests/cc/cxx17_wrapper.cpp`) as a
/// standalone executable in `OUT_DIR`, compiled with `-fno-exceptions
/// -fno-rtti` and, when both compilers support them, AddressSanitizer plus
/// UndefinedBehaviorSanitizer, and hand its path, sanitizer status and
/// LeakSanitizer self-check to the Rust tests via `rustc-env`.
///
/// It is an executable rather than a second linked-in archive because what it
/// pins is process-wide: the sanitizer runtimes instrument the whole image,
/// `-fno-exceptions` changes how the standard library reports allocation
/// failure, and the contract's default-config section changes the process cwd
/// and environment. The in-crate archive built from the same TU keeps the
/// exceptions-enabled, unsanitised compile that `cargo test` runs in-process
/// on every target, MSVC included.
///
/// Both compilers must agree on the sanitizers: the runtime objects come from
/// the C driver, the wrapper TU and the link from the C++ driver, and a
/// half-instrumented image fails at startup. `-fno-sanitize=vptr` because the
/// vptr check needs RTTI. `-fno-sanitize-recover=undefined` makes every UBSan
/// report fatal on its own; the test's `UBSAN_OPTIONS` restates it. Both
/// drivers carry the in-crate archive's `-Werror`; the C++ compile adds only
/// the standard and `-pedantic-errors` on top.
///
/// `..._STATUS` follows the other standalone drivers: `skipped` for a cross
/// build (the call site is unix-only, so a Windows target emits no status and
/// the test that reads it is `cfg(unix)`), `failed:<why>` for a build
/// failure, which the test turns into a panic.
fn build_cxx17_noexcept(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    const STATUS: &str = "OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_STATUS";
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env={STATUS}=skipped");
        return;
    }
    let out_dir = out_dir();
    let source = manifest_dir.join("tests/cc/cxx17_wrapper.cpp");
    let mut source_files = source_files.to_vec();
    source_files.push(manifest_dir.join("tests/cc/streams_c.c"));
    let binary = out_dir.join("cxx17_wrapper_noexcept");
    let object_dir = out_dir.join("cxx17_noexcept_runtime");
    let c_tool = c_build(include_dir).get_compiler();
    let cxx_tool = cpp17_build(include_dir).get_compiler();
    let sanitizers = probe_asan(&c_tool, &out_dir, "asan_cxx17_noexcept_c", ProbeLang::C)
        && probe_asan(
            &cxx_tool,
            &out_dir,
            "asan_cxx17_noexcept_cxx",
            ProbeLang::Cxx,
        )
        && probe_sanitizer(
            &c_tool,
            &out_dir,
            "ubsan_cxx17_noexcept_c",
            ProbeLang::C,
            "-fsanitize=undefined",
        )
        && probe_sanitizer(
            &cxx_tool,
            &out_dir,
            "ubsan_cxx17_noexcept_cxx",
            ProbeLang::Cxx,
            "-fsanitize=undefined",
        );
    // As in `build_abandon_repro`: built here, run by the test, so the leak
    // verdict is about the host that runs it. The two-copy test below shares
    // this one probe.
    let leak_self_check = sanitizers
        .then(|| build_leak_self_check(&c_tool, &out_dir, "cxx17_noexcept"))
        .flatten();
    let failed = |why: String| println!("cargo:rustc-env={STATUS}=failed:{why}");

    let common = |command: &mut std::process::Command| {
        command
            .arg("-O1")
            .arg("-g")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg(format!("-I{}", include_dir.display()));
        if sanitizers {
            command
                .arg("-fsanitize=address,undefined")
                .arg("-fno-sanitize-recover=undefined")
                .arg("-fno-omit-frame-pointer");
        }
    };

    if let Err(error) = fs::create_dir_all(&object_dir) {
        failed(format!(
            "could not create {} ({error})",
            object_dir.display()
        ));
        return;
    }
    let mut command = c_tool.to_command();
    common(&mut command);
    command
        .current_dir(&object_dir)
        .arg("-std=c99")
        .arg("-c")
        .args(&source_files);
    match command.status() {
        Ok(status) if status.success() => {}
        result => {
            failed(format!("the runtime objects did not build ({result:?})"));
            return;
        }
    }
    let objects = source_files
        .iter()
        .map(|source| {
            let stem = source.file_stem().expect("a C source has a file name");
            object_dir.join(stem).with_extension("o")
        })
        .collect::<Vec<_>>();

    let mut command = cxx_tool.to_command();
    common(&mut command);
    command
        .arg("-std=c++17")
        .arg("-Werror")
        .arg("-pedantic-errors")
        .arg("-fno-exceptions")
        .arg("-fno-rtti")
        .arg("-DOVSTORAGE_CXX17_STANDALONE");
    if sanitizers {
        command.arg("-fno-sanitize=vptr");
    }
    command
        .arg(&source)
        .args(&objects)
        .arg("-o")
        .arg(&binary)
        .arg("-lpthread")
        .arg("-ldl");
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env={STATUS}=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_BIN={}",
                binary.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_ASAN={}",
                if sanitizers { "1" } else { "0" }
            );
            // Absent when the sanitizers are unavailable or the probe would
            // not compile; the test treats absence as "cannot demonstrate
            // leak detection".
            if let Some(probe) = &leak_self_check {
                println!(
                    "cargo:rustc-env=OVSTORAGE_C_SOURCE_CXX17_NOEXCEPT_LEAK_PROBE={}",
                    probe.display()
                );
            }
        }
        result => failed(format!(
            "cxx17_wrapper.cpp did not build without exceptions ({result:?})"
        )),
    }
}

/// Build the C++17-wrapper two-copy driver: two shared libraries, each
/// embedding its own copy of the pure-C runtime (every `.c` under `src/`,
/// compiled with `-fvisibility=hidden` as the source-drop README requires) plus
/// `tests/cc/two_copy_cxx17_lib.cpp`, and a C driver
/// (`tests/cc/two_copy_cxx17_main.c`) that links both and hands a Stack from
/// one to the other through `Stack::share()` / `Stack::adopt()`.
///
/// The C++ translation unit is compiled at `-std=c++17` WITHOUT
/// `-fvisibility=hidden`: it stands for a component that includes
/// `ovstorage_cxx17.hpp` with default visibility, so only the header keeps the
/// wrapper's inline code private to each library. The driver checks that each
/// library runs its own wrapper code; the harness checks the libraries'
/// dynamic symbol tables with `nm -D`, so their paths are exported as well.
///
/// Both libraries AND the driver carry the same `address,undefined` pair when
/// both compilers probe clean: an uninstrumented executable over instrumented
/// libraries fails at startup, because the sanitizer runtime must come first
/// in its library list. `-Wl,--no-undefined` only without them, whose runtime
/// references stay unresolved in a shared object until the executable loads
/// it (see `build_abandon_repro`).
///
/// Linux only: the driver identifies images with `dladdr` and the visibility
/// property it pins is the ELF one. `..._STATUS` follows the other standalone
/// drivers: `skipped` only for a non-native or non-Linux build, `failed:<why>`
/// for a build failure, which the test turns into a panic.
fn build_two_copy_cxx17(manifest_dir: &Path, include_dir: &Path, source_files: &[PathBuf]) {
    const STATUS: &str = "OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_STATUS";
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty()
        || host != target
        || std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
    {
        println!("cargo:rustc-env={STATUS}=skipped");
        return;
    }
    let out_dir = out_dir();
    let tests_dir = manifest_dir.join("tests/cc");
    let library_source = tests_dir.join("two_copy_cxx17_lib.cpp");
    let driver = tests_dir.join("two_copy_cxx17_main.c");
    let binary = out_dir.join("two_copy_cxx17");
    let object_dir = out_dir.join("two_copy_cxx17_runtime");
    let c_tool = c_build(include_dir).get_compiler();
    let cxx_tool = cpp17_build(include_dir).get_compiler();
    let sanitizers = probe_asan(&c_tool, &out_dir, "asan_two_copy_cxx17_c", ProbeLang::C)
        && probe_asan(
            &cxx_tool,
            &out_dir,
            "asan_two_copy_cxx17_cxx",
            ProbeLang::Cxx,
        )
        && probe_sanitizer(
            &c_tool,
            &out_dir,
            "ubsan_two_copy_cxx17_c",
            ProbeLang::C,
            "-fsanitize=undefined",
        )
        && probe_sanitizer(
            &cxx_tool,
            &out_dir,
            "ubsan_two_copy_cxx17_cxx",
            ProbeLang::Cxx,
            "-fsanitize=undefined",
        );
    let failed = |why: String| println!("cargo:rustc-env={STATUS}=failed:{why}");

    let common = |command: &mut std::process::Command| {
        command
            .arg("-O1")
            .arg("-g")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg(format!("-I{}", include_dir.display()))
            .arg(format!("-I{}", tests_dir.display()));
        if sanitizers {
            command
                .arg("-fsanitize=address,undefined")
                .arg("-fno-sanitize-recover=undefined")
                .arg("-fno-omit-frame-pointer");
        }
    };

    // The runtime, compiled once with hidden visibility; each library links
    // these objects into its own image, so each gets its own copy.
    if let Err(error) = fs::create_dir_all(&object_dir) {
        failed(format!(
            "could not create {} ({error})",
            object_dir.display()
        ));
        return;
    }
    let mut command = c_tool.to_command();
    common(&mut command);
    command
        .current_dir(&object_dir)
        .arg("-std=c99")
        .arg("-fPIC")
        .arg("-fvisibility=hidden")
        .arg("-c")
        .args(source_files);
    match command.status() {
        Ok(status) if status.success() => {}
        result => {
            failed(format!("the runtime objects did not build ({result:?})"));
            return;
        }
    }
    let objects = source_files
        .iter()
        .map(|source| {
            let stem = source.file_stem().expect("a C source has a file name");
            object_dir.join(stem).with_extension("o")
        })
        .collect::<Vec<_>>();

    let mut builds = Vec::new();
    for copy in ["a", "b"] {
        let library = out_dir.join(format!("libovstorage_two_copy_cxx17_{copy}.so"));
        let mut command = cxx_tool.to_command();
        common(&mut command);
        command
            .arg("-std=c++17")
            .arg("-Werror")
            .arg("-pedantic-errors")
            .arg("-fPIC")
            .arg("-shared")
            // Deliberately no -fvisibility=hidden: see the doc comment.
            .arg(format!("-DOVSTORAGE_CXX17_COPY_PREFIX=cxx17_copy_{copy}_"))
            .arg(&library_source)
            .args(&objects)
            .arg(format!("-Wl,-soname,libovstorage_two_copy_cxx17_{copy}.so"));
        if !sanitizers {
            command.arg("-Wl,--no-undefined");
        }
        command.arg("-o").arg(&library).arg("-lpthread").arg("-ldl");
        match command.spawn() {
            Ok(child) => builds.push((copy, library, child)),
            Err(error) => {
                failed(format!("could not launch the copy {copy} link ({error})"));
                return;
            }
        }
    }
    let mut failure = None;
    let mut libraries = Vec::new();
    for (copy, library, mut child) in builds {
        match child.wait() {
            Ok(status) if status.success() => libraries.push(library),
            result => {
                failure.get_or_insert(format!("copy {copy} did not build ({result:?})"));
            }
        }
    }
    if let Some(failure) = failure {
        failed(failure);
        return;
    }
    let [lib_a, lib_b] = <[PathBuf; 2]>::try_from(libraries).expect("two libraries were linked");

    let mut command = c_tool.to_command();
    common(&mut command);
    command
        .arg("-std=c99")
        .arg("-Werror")
        .arg(&driver)
        .arg(format!("-L{}", out_dir.display()))
        .arg("-lovstorage_two_copy_cxx17_a")
        .arg("-lovstorage_two_copy_cxx17_b")
        .arg(format!("-Wl,-rpath,{}", out_dir.display()))
        .arg("-o")
        .arg(&binary)
        .arg("-ldl")
        .arg("-lpthread");
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env={STATUS}=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_BIN={}",
                binary.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_LIB_A={}",
                lib_a.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_LIB_B={}",
                lib_b.display()
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_TWO_COPY_CXX17_ASAN={}",
                if sanitizers { "1" } else { "0" }
            );
        }
        result => failed(format!("two_copy_cxx17_main.c did not build ({result:?})")),
    }
}

/// Build the two `task<T>` lifetime regressions as standalone executables in
/// `OUT_DIR`, with AddressSanitizer when the toolchain supports it, and hand
/// each path plus whether ASan is active to the Rust tests via `rustc-env`.
///
/// They are executables rather than linked-in TUs because both failure modes
/// are a hang or a sanitizer abort: the harness runs them under a timeout in
/// their own process. They exercise only the header-only parts of
/// `ovstorage.hpp` — `task<T>`, its promise/`final_awaiter` abandon state
/// machine, and `detail::awaiter_base` — with their own awaiters standing in
/// for the C ABI's `on_complete`, so they need no runtime and reference no
/// `ovstorage_*` symbol.
///
/// `..._STATUS` is always emitted and decides what the Rust test does. Only a
/// non-native build reports `skipped`; a compile or link failure reports
/// `failed`, which the test turns into a panic. A toolchain that cannot build
/// the wrapper at all never reaches here — [`probe_cpp20`] gates the call —
/// so an internal compiler error in either regression is a hard failure
/// rather than a silent loss of both.
fn build_task_drop_repros(manifest_dir: &Path, include_dir: &Path) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    let out_dir = out_dir();

    for (source_name, binary_name, status_env, binary_env, asan_env) in TASK_DROP_REPROS {
        if host.is_empty() || host != target {
            println!("cargo:rustc-env={status_env}=skipped");
            continue;
        }
        let tool = cpp20_build(include_dir).get_compiler();
        let source = manifest_dir.join("tests/cc").join(source_name);
        let binary = out_dir.join(if cfg!(windows) {
            format!("{binary_name}.exe")
        } else {
            binary_name.to_string()
        });
        let mut command = tool.to_command();
        if tool.is_like_msvc() {
            // cl writes its object and debug-info files relative to the
            // working directory unless /Fo and /Fd say otherwise, so both are
            // pinned into OUT_DIR alongside the binary.
            //
            // These regressions need BOTH halves, and on MSVC they come from
            // two different tools. MSVC's AddressSanitizer has no leak
            // detector, so the debug CRT (/MDd + _CrtDumpMemoryLeaks) supplies
            // the unreclaimed-frame half; /fsanitize=address supplies the
            // freed-frame-access and double-free half, which the CRT heap
            // cannot see at all because those leave no outstanding
            // allocation. Reporting `crt` alone as "sanitized" claimed
            // coverage this build never had.
            //
            // Verified on cl.exe 14.44.35207 that the two compose: /MDd with
            // /fsanitize=address builds, runs, and reports
            // `heap-use-after-free`.
            let msvc_asan = probe_asan(&tool, &out_dir, "asan_cpp_msvc", ProbeLang::Cxx);
            command
                .current_dir(&out_dir)
                // `get_compiler()` does not carry `cpp20_build`'s `.std()`,
                // so the standard has to be restated here exactly as the
                // non-MSVC branch below restates `-std=c++20`. Without it
                // cl.exe defaults below C++20 and both drivers fail on
                // `std::suspend_never` — verified: C2039 without the flag,
                // clean with it.
                .arg("/std:c++20")
                .arg("/O1")
                .arg("/MDd")
                .arg("/Zi");
            if msvc_asan {
                command.arg("/fsanitize=address");
            }
            command
                .arg(format!(
                    "/Fo{}",
                    out_dir.join(format!("{binary_name}.obj")).display()
                ))
                .arg(format!(
                    "/Fd{}",
                    out_dir.join(format!("{binary_name}.pdb")).display()
                ))
                .arg(format!("/I{}", include_dir.display()))
                .arg(&source)
                .arg(format!("/Fe:{}", binary.display()));
            match command.status() {
                Ok(status) if status.success() => {
                    println!("cargo:rustc-env={status_env}=built");
                    println!("cargo:rustc-env={binary_env}={}", binary.display());
                    // `crt` means leaks only; `crt+asan` means the
                    // freed-frame half is covered too. The runner refuses
                    // the former under OVSTORAGE_REQUIRE_SANITIZERS.
                    println!(
                        "cargo:rustc-env={asan_env}={}",
                        if msvc_asan { "crt+asan" } else { "crt" }
                    );
                }
                result => {
                    println!(
                        "cargo:rustc-env={status_env}=failed:{source_name} did not build ({result:?})"
                    );
                }
            }
            continue;
        }
        let asan = probe_asan(&tool, &out_dir, "asan_cpp", ProbeLang::Cxx);
        command
            .arg("-std=c++20")
            .arg("-O1")
            .arg("-g")
            .arg(format!("-I{}", include_dir.display()))
            .arg("-pthread");
        if asan {
            command
                .arg("-fsanitize=address")
                .arg("-fno-omit-frame-pointer");
        }
        command.arg(&source).arg("-o").arg(&binary);
        match command.status() {
            Ok(status) if status.success() => {
                println!("cargo:rustc-env={status_env}=built");
                println!("cargo:rustc-env={binary_env}={}", binary.display());
                println!(
                    "cargo:rustc-env={asan_env}={}",
                    if asan { "1" } else { "0" }
                );
            }
            result => {
                println!(
                    "cargo:rustc-env={status_env}=failed:{source_name} did not build ({result:?})"
                );
            }
        }
    }
}

/// What running the coroutine-frame probe said about THIS toolchain.
///
/// Returned rather than only exported, because the answer changes how the
/// `sync_wait` regression is built: a toolchain that races its own coroutine
/// frames cannot give a meaningful TSan verdict on anything that awaits.
#[derive(Clone, Copy, PartialEq, Eq)]
enum CoroFrames {
    /// The probe ran both loops to completion with no TSan report.
    RaceFree,
    /// The probe halted on a report from the loop that publishes its handle
    /// inside `await_suspend`.
    Racy,
    /// No verdict: TSan is unavailable, the probe did not build, it did not
    /// run natively, it timed out, or it failed its own self-check.
    Unknown,
}

impl CoroFrames {
    fn as_str(self) -> &'static str {
        match self {
            CoroFrames::RaceFree => "race-free",
            CoroFrames::Racy => "racy",
            CoroFrames::Unknown => "unknown",
        }
    }
}

/// Build AND RUN the ovstorage-free coroutine-frame probe, and report whether
/// this compiler emits coroutine frames that can be resumed from another thread
/// without racing the frame's own bookkeeping.
///
/// GCC 15 gives every coroutine frame a 16-bit `_Coro_frame_refcount` and
/// manipulates it non-atomically from
/// both the ramp and the actor, so any coroutine that publishes its handle from
/// inside `await_suspend` — the only conforming place for a callback-driven
/// awaiter — races it. TSan reports that as a data race *inside the awaiting
/// coroutine*, which reads exactly like a defect in `ovstorage.hpp`. It is not;
/// the same report comes out of a standalone program that includes no ovstorage
/// header at all, which is precisely what `coroutine_frame_refcount_race.cpp`
/// is. Establishing that separately keeps the compiler verdict out of the
/// `sync_wait` leg.
///
/// The verdict is derived by RUNNING the probe, as `probe_sanitizer` already
/// runs its trivial binary: whether the codegen races is not a question the
/// build script can answer by inspecting flags or version strings. The probe's
/// exit code is the whole contract — 0 race-free, 1 a TSan report, 2 its own
/// self-check failed — so its output is discarded rather than inherited, which
/// also keeps a chatty child from writing anything into this script's stdout,
/// where Cargo reads `cargo:` directives.
///
/// Without TSan there is nothing to detect, so the verdict is `unknown` and the
/// probe is still built and exported: it then catches a wrong resumption count
/// or a hang, which is worth keeping even though it is not the interesting half.
///
/// Unlike its siblings this compile deliberately does NOT pass `-I` for the
/// shipped headers. The probe's entire value is that its verdict cannot be
/// about `ovstorage.hpp`, and an include path that lets it grow an include
/// later would quietly destroy that.
///
/// Concretely: `configure_common` calls `build.include(include_dir)`, and
/// `cc::Build::get_compiler()` propagates every include directory into the
/// returned `Tool`'s args.  Bypassing `configure_common` (and `cpp20_build`)
/// keeps that path out of `tool.to_command()` entirely.
fn build_coroutine_frame_probe(manifest_dir: &Path) -> CoroFrames {
    let export = |status: &str, verdict: CoroFrames| {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_CORO_FRAME_PROBE_STATUS={status}");
        println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_TOOLCHAIN_CORO_FRAMES={}",
            verdict.as_str()
        );
        verdict
    };

    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        return export("skipped", CoroFrames::Unknown);
    }
    let out_dir = out_dir();
    // Build with warnings as errors but without `configure_common`'s
    // `.include()`: calling `cpp20_build` would carry `include_dir` into
    // `tool.to_command()` via `get_compiler()`, defeating the invariant above.
    let tool = {
        let mut build = cc::Build::new();
        build
            .cpp(true)
            .std("c++20")
            .warnings(true)
            .warnings_into_errors(true);
        build.get_compiler()
    };

    // The compiler identification travels with the verdict: every diagnostic
    // this feeds names a toolchain defect, and "which toolchain" is the first
    // thing a reader of that message needs.
    println!(
        "cargo:rustc-env=OVSTORAGE_C_SOURCE_CORO_FRAME_COMPILER={}",
        compiler_version_line(&tool)
    );

    let tsan = probe_sanitizer(
        &tool,
        &out_dir,
        "tsan_cpp",
        ProbeLang::Cxx,
        "-fsanitize=thread",
    );
    let source = manifest_dir.join("tests/cc/coroutine_frame_refcount_race.cpp");
    let binary = out_dir.join("coroutine_frame_refcount_race");

    let mut command = tool.to_command();
    command
        .arg("-std=c++20")
        .arg("-O1")
        .arg("-g")
        .arg("-pthread");
    if tsan {
        command
            .arg("-fsanitize=thread")
            .arg("-fno-omit-frame-pointer");
    }
    command.arg(&source).arg("-o").arg(&binary);
    match command.status() {
        Ok(status) if status.success() => {}
        result => {
            return export(
                &format!("failed:coroutine_frame_refcount_race.cpp did not build ({result:?})"),
                CoroFrames::Unknown,
            );
        }
    }
    println!(
        "cargo:rustc-env=OVSTORAGE_C_SOURCE_CORO_FRAME_PROBE_BIN={}",
        binary.display()
    );
    if !tsan {
        return export("built-without-tsan", CoroFrames::Unknown);
    }

    let run = run_with_timeout(&binary, std::time::Duration::from_secs(180));
    let verdict = match run.as_ref().map(|run| run.code) {
        Some(Some(0)) => CoroFrames::RaceFree,
        // Exit 1 alone is NOT the verdict — see `probe_reported_its_own_race`.
        Some(Some(1)) if run.as_ref().is_some_and(probe_reported_its_own_race) => CoroFrames::Racy,
        // A self-check failure, a signal, a timeout, or a report that is not
        // this probe's says the probe did not work — NOT that the toolchain is
        // fine, and not that it is affected either. Warn rather than fold it
        // into either verdict, so a probe that quietly stopped probing is
        // visible.
        other => {
            println!(
                "cargo:warning=the coroutine-frame toolchain probe did not produce a \
                 verdict ({other:?}{}); this build cannot say whether this compiler's \
                 coroutine frames are race-free",
                run.as_ref().map(probe_failure_hint).unwrap_or_default()
            );
            CoroFrames::Unknown
        }
    };
    export("built", verdict)
}

/// Did the probe report the race it exists to detect, or merely *a* race?
///
/// `exitcode=1` is what ThreadSanitizer exits with for ANY report or runtime
/// failure — a race inside libstdc++, a startup failure such as "unexpected
/// memory mapping", a report provoked by the control loop. Mapping a bare 1 to
/// `Racy` would let any of those switch ThreadSanitizer off for the sync_wait
/// regression and print a confident, wrong diagnosis naming the compiler. That
/// is the same species of mistake this probe was written to correct, so the
/// exit code is checked against what the process actually said.
///
/// Two conditions, both necessary:
///
/// * the control loop printed its completion marker, so whatever TSan halted on
///   happened AFTER the control finished and is not the control's own; and
/// * the report is a `data race` naming the racy loop's coroutine, on a
///   two-byte access — the frame's refcount width.
///
/// The markers are the driver's, and its `OUTPUT CONTRACT` comment
/// (`tests/cc/coroutine_frame_refcount_race.cpp`) is where they are defined.
/// `tests/roundtrip.rs` repeats this check for its own re-run; all three move
/// together. Matching sanitizer output by literal follows `LEAK_PROBE_REPORT`
/// in that file.
fn probe_reported_its_own_race(run: &ProbeRun) -> bool {
    const CONTROL_OK: &str = "coroutine_frame_refcount_race: control (publish after the ramp) ok";
    const RACY_FUNCTION: &str = "publishes_during_the_ramp";
    // The frame is a heap block; that line survives an unsymbolized report,
    // where the function name does not (no llvm-symbolizer/addr2line on the
    // host prints `<null> (binary+0xNNNN)` instead).
    const RACY_FRAME_BLOCK: &str = "Location is heap block";

    run.stdout.contains(CONTROL_OK)
        && run.stderr.contains("data race")
        && run.stderr.contains("of size 2")
        && (run.stderr.contains(RACY_FUNCTION) || run.stderr.contains(RACY_FRAME_BLOCK))
}

/// A one-line excerpt of what the probe said, for the `cargo:warning` above.
///
/// `cargo:warning` is a single line, so this picks the sanitizer's own summary
/// when there is one and truncates. Without it "did not produce a verdict" is
/// unactionable: the whole point of the check that rejected this run is that
/// something else was reported, and a developer cannot chase what they cannot
/// see.
fn probe_failure_hint(run: &ProbeRun) -> String {
    let line = run
        .stderr
        .lines()
        .find(|line| line.starts_with("SUMMARY:"))
        .or_else(|| run.stderr.lines().find(|line| !line.trim().is_empty()));
    match line {
        Some(line) => format!(
            ", it said: {}",
            line.trim().chars().take(200).collect::<String>()
        ),
        None => String::new(),
    }
}

/// First line of the compiler's `--version`, or `unknown`.
///
/// `tool.path()` rather than `tool.to_command()`: the latter carries the flags
/// `cc` has accumulated, and a `--version` run is not the place to find out one
/// of them is rejected.
fn compiler_version_line(tool: &cc::Tool) -> String {
    std::process::Command::new(tool.path())
        .arg("--version")
        .output()
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| {
            String::from_utf8_lossy(&output.stdout)
                .lines()
                .next()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .map(str::to_owned)
        })
        .unwrap_or_else(|| "unknown".to_owned())
}

/// What the probe did and what it printed.
struct ProbeRun {
    /// `None` when a signal killed it.
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run `binary` under TSan's halt-on-first-report settings and return what it
/// did, or `None` if it did not exit within `timeout`.
///
/// The streams are collected rather than discarded because the exit code alone
/// does not identify WHICH report a sanitizer exit stands for; see
/// [`probe_reported_its_own_race`]. Piping also keeps a chatty child out of
/// this script's stdout, where Cargo reads `cargo:` directives — the reason
/// they were nulled before. Reading after exit is safe here for the same
/// reason it is in the test harness: under `halt_on_error=1` the probe prints
/// one report, far below the pipe buffer that would deadlock the read.
///
/// A build script that runs a program with a spin-wait in it needs a bound. The
/// probe hands handles between two threads and waits for counts to advance, so
/// a toolchain that mis-schedules it would hang this build forever rather than
/// report `unknown`, and a hung build gives a developer far less to go on than
/// a skipped verdict does.
///
/// `abort_on_error=0` because sanitizer_common defaults it to 1 on Darwin: a
/// report there raises `SIGABRT`, `code()` is `None` for a signalled child, and
/// this would record `Unknown` for a detection that plainly worked — building
/// the sync_wait regression WITH TSan on an affected compiler and restoring the
/// exact misdirection this probe exists to remove. It must stay in step with
/// `run_driver` in `tests/roundtrip.rs`, which reads the same contract.
fn run_with_timeout(binary: &Path, timeout: std::time::Duration) -> Option<ProbeRun> {
    let mut child = std::process::Command::new(binary)
        .env(
            "TSAN_OPTIONS",
            "halt_on_error=1:exitcode=1:abort_on_error=0",
        )
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .ok()?;
    let deadline = std::time::Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(std::time::Duration::from_millis(25));
            }
            Err(_) => return None,
        }
    }
    let output = child.wait_with_output().ok()?;
    Some(ProbeRun {
        code: output.status.code(),
        stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// Why the `sync_wait` regression is being built without ThreadSanitizer.
///
/// Two different facts about the host produce the same degraded build, and they
/// must not share a message: one is "this machine cannot run TSan", the other is
/// "this compiler's own codegen races, so TSan's answer would not be about
/// `ovstorage.hpp`". Telling a developer the first when the second is true is
/// exactly the misdirection this whole change set exists to undo.
enum SyncWaitDegradation {
    /// TSan did not compile, link or start here.
    NoTsanRuntime,
    /// The toolchain races its own coroutine frames — see
    /// [`build_coroutine_frame_probe`].
    RacyCoroutineFrames,
}

/// Build the `sync_wait` destruction-race regression.
///
/// It needs ThreadSanitizer, not AddressSanitizer. The defect it pins is the
/// completing thread touching the waiter's condition variable after the
/// waiter destroyed it, and the touch happens inside `pthread_cond_broadcast`
/// — uninstrumented libc as far as ASan is concerned, so ASan sees nothing.
/// TSan intercepts the condvar calls and reports the destroy/broadcast pair
/// directly.
///
/// TSan is probed by compiling, linking AND running a trivial program,
/// because it fails at startup on some hosts ("unexpected memory mapping").
/// Without it the driver still builds and runs — it catches a wrong outcome
/// or a hang — and reports `built-without-tsan` so the test says which
/// coverage it actually got. That degraded mode CANNOT detect the condvar
/// destruction race itself, so CI sets `OVSTORAGE_REQUIRE_TSAN=1` and a
/// missing TSan runtime becomes a hard failure there rather than a leg that
/// silently stops checking the thing it exists to check.
///
/// A toolchain whose coroutine frames are not race-free takes that SAME
/// degraded path, for a different reason. This driver awaits, so every
/// iteration builds a coroutine frame; on GCC 15 the frame's non-atomic
/// refcount races whenever the body is resumed from the completing thread, and
/// TSan halts on that instead of on the condvar. The result is a `sync_wait`
/// test failing for a defect that is not in `sync_wait`. Building without
/// TSan here keeps the outcome/hang coverage, and the compiler defect gets
/// reported by the test that actually pins it
/// (`cpp20_toolchain_coroutine_frames_are_race_free`) rather than by this one.
/// `OVSTORAGE_REQUIRE_TSAN=1` still fails hard, so CI cannot lose the condvar
/// coverage without saying so if a runner image moves to an affected compiler.
fn build_sync_wait_race(manifest_dir: &Path, include_dir: &Path, coro_frames: CoroFrames) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_SYNC_WAIT_RACE_STATUS=skipped");
        return;
    }
    let out_dir = out_dir();
    let tool = cpp20_build(include_dir).get_compiler();
    // A racy verdict already implies TSan works — the probe cannot reach one
    // otherwise — so the order here only decides which message wins in a case
    // that cannot occur, and the missing runtime is the more basic fact.
    let degradation = if !probe_sanitizer(
        &tool,
        &out_dir,
        "tsan_cpp",
        ProbeLang::Cxx,
        "-fsanitize=thread",
    ) {
        Some(SyncWaitDegradation::NoTsanRuntime)
    } else if coro_frames == CoroFrames::Racy {
        Some(SyncWaitDegradation::RacyCoroutineFrames)
    } else {
        None
    };
    let tsan = degradation.is_none();
    if std::env::var(REQUIRE_TSAN_ENV).as_deref() == Ok("1") {
        match degradation {
            None => {}
            Some(SyncWaitDegradation::NoTsanRuntime) => panic!(
                "{REQUIRE_TSAN_ENV}=1 but this toolchain cannot compile, link and run a \
                 ThreadSanitizer binary. Without TSan the sync_wait regression cannot \
                 observe the condvar destruction race it exists to pin."
            ),
            Some(SyncWaitDegradation::RacyCoroutineFrames) => panic!(
                "{REQUIRE_TSAN_ENV}=1 but this compiler ({}) does not emit race-free \
                 coroutine frames, so a TSan build of the sync_wait regression reports \
                 the COMPILER's race and never reaches the condvar race it exists to \
                 pin.\n\nThis is a defect in the compiler, not in ovstorage.hpp: it \
                 gives every coroutine frame a non-atomic refcount that the ramp and \
                 the resuming thread decrement concurrently. Coroutine code that can \
                 resume on another thread before its ramp returns is affected, whoever \
                 wrote it. The standalone probe \
                 `cpp20_toolchain_coroutine_frames_are_race_free` pins it with no \
                 ovstorage header involved.\n\nBuild the C++ wrapper with GCC 13/14 or \
                 Clang 17+ to keep the condvar coverage. Unsetting \
                 {REQUIRE_TSAN_ENV} instead keeps this leg running WITHOUT TSan, \
                 where it still catches a wrong outcome or a hang but cannot see the \
                 destruction race. {ACKNOWLEDGE_UNSUPPORTED_TOOLCHAIN_ENV}=1 is a \
                 local-only switch and is refused under {REQUIRE_TSAN_ENV}=1.",
                compiler_version_line(&tool)
            ),
        }
    }
    let source = manifest_dir.join("tests/cc/sync_wait_destroy_race.cpp");
    let binary = out_dir.join("sync_wait_destroy_race");

    let mut command = tool.to_command();
    command
        .arg("-std=c++20")
        .arg("-O1")
        .arg("-g")
        .arg(format!("-I{}", include_dir.display()))
        .arg("-pthread");
    if tsan {
        command
            .arg("-fsanitize=thread")
            .arg("-fno-omit-frame-pointer");
    } else {
        // Override any -fsanitize=thread inherited from CXXFLAGS: tool.to_command()
        // carries the full environment, and CXXFLAGS=-fsanitize=thread would
        // otherwise enable TSan despite the degradation path intending a plain build.
        command.arg("-fno-sanitize=thread");
    }
    command.arg(&source).arg("-o").arg(&binary);
    match command.status() {
        Ok(status) if status.success() => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_SYNC_WAIT_RACE_STATUS={}",
                match degradation {
                    None => "built",
                    Some(SyncWaitDegradation::NoTsanRuntime) => "built-without-tsan",
                    Some(SyncWaitDegradation::RacyCoroutineFrames) =>
                        "built-without-tsan-racy-coroutine-frames",
                }
            );
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_SYNC_WAIT_RACE_BIN={}",
                binary.display()
            );
        }
        result => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_SYNC_WAIT_RACE_STATUS=failed:\
                 sync_wait_destroy_race.cpp did not build ({result:?})"
            );
        }
    }
}

/// Build the C-callback allocation-failure driver as a standalone executable
/// in `OUT_DIR`, linking the C archive `main` has already produced.
///
/// An executable rather than another linked-in TU for three reasons. It
/// replaces the global `operator new` and interposes `free`, which must not
/// reach the rest of the test binary. Two of the failure modes it pins are
/// process-wide — a boundary that never resumes its coroutine hangs, and one
/// that lets an exception escape a `noexcept` thunk calls `std::terminate` —
/// so the harness runs it under a timeout in its own process. And the `free`
/// interposition is incompatible with AddressSanitizer's allocator, so this
/// driver deliberately builds without sanitizers; its assertions are exact and
/// need no leak checker.
///
/// `..._STATUS` is always emitted and decides what the Rust test does. A
/// non-native build reports `skipped`, and a toolchain outside the driver's
/// two library assumptions reports `unsupported-c-library` or
/// `unsupported-cxx-library`; a compile or link failure reports `failed`,
/// which the test turns into a panic, so a driver that stops building cannot
/// quietly delete the coverage.
fn build_callback_boundaries(source: &Path, include_dir: &Path) {
    let host = std::env::var("HOST").unwrap_or_default();
    let target = std::env::var("TARGET").unwrap_or_default();
    if host.is_empty() || host != target {
        println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_CALLBACK_BOUNDARIES_STATUS=skipped");
        return;
    }
    // The driver's leak assertion interposes `free` and forwards to
    // `__libc_free`, which only exists on glibc. Everywhere else the driver
    // would fail to LINK, and a link failure is supposed to mean a real
    // regression — so screen the C library out here instead.
    let glibc = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("linux")
        && std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu");
    if !glibc {
        println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_CALLBACK_BOUNDARIES_STATUS=unsupported-c-library"
        );
        return;
    }
    let out_dir = out_dir();
    let binary = out_dir.join("callback_boundaries");
    let tool = cpp20_build(include_dir).get_compiler();

    // And the C++ standard library, which the C-library screen above does not
    // imply: a linux-gnu target built with `-stdlib=libc++` links and runs.
    if !probe_libstdcxx(&tool, &out_dir) {
        println!(
            "cargo:rustc-env=OVSTORAGE_C_SOURCE_CALLBACK_BOUNDARIES_STATUS=unsupported-cxx-library"
        );
        return;
    }

    let mut command = tool.to_command();
    command
        .arg("-std=c++20")
        .arg("-O1")
        .arg("-g")
        .arg("-Wall")
        .arg("-Wextra")
        .arg(format!("-I{}", include_dir.display()))
        .arg("-pthread")
        .arg(source)
        .arg("-o")
        .arg(&binary)
        .arg(format!("-L{}", out_dir.display()))
        .arg("-lovstorage_c_source")
        .arg("-ldl");
    match command.status() {
        Ok(status) if status.success() => {
            println!("cargo:rustc-env=OVSTORAGE_C_SOURCE_CALLBACK_BOUNDARIES_STATUS=built");
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_CALLBACK_BOUNDARIES_BIN={}",
                binary.display()
            );
        }
        result => {
            println!(
                "cargo:rustc-env=OVSTORAGE_C_SOURCE_CALLBACK_BOUNDARIES_STATUS=failed:\
                 callback_boundaries_cpp20.cpp did not build ({result:?})"
            );
        }
    }
}

/// (source, binary, status env, binary env, ASan env) for each regression.
const TASK_DROP_REPROS: [(&str, &str, &str, &str, &str); 2] = [
    (
        "task_drop_before_await.cpp",
        "task_drop_before_await",
        "OVSTORAGE_C_SOURCE_TASK_DROP_STATUS",
        "OVSTORAGE_C_SOURCE_TASK_DROP_BIN",
        "OVSTORAGE_C_SOURCE_TASK_DROP_ASAN",
    ),
    (
        "task_drop_after_worker_park.cpp",
        "task_drop_after_worker_park",
        "OVSTORAGE_C_SOURCE_TASK_WORKER_PARK_STATUS",
        "OVSTORAGE_C_SOURCE_TASK_WORKER_PARK_BIN",
        "OVSTORAGE_C_SOURCE_TASK_WORKER_PARK_ASAN",
    ),
];

/// Return true only if `tool` compiles against libstdc++.
///
/// The allocation-failure driver arms its trap on an EXACT byte count, and
/// those counts are libstdc++'s: `len + 1` for a `std::string` copy of a
/// `len >= 16` C string, `n` for a range insert of `n` bytes into an empty
/// `std::vector`. Under a standard library that sizes differently the trap
/// arms a size that never occurs, and the driver's own "the injection never
/// fired" guard turns that into a hard failure.
///
/// That failure is right for a SUPPORTED toolchain whose allocation behaviour
/// changed — a real regression in an assumption the driver depends on — and
/// wrong for a toolchain the driver simply does not cover, where the answer is
/// a skip. Only a screen can tell those two apart, so the screen lives here
/// and the trap keeps its exact match.
///
/// The probe compiles with `tool`, which carries the crate's configured
/// compiler and the environment's `CXXFLAGS`, so a `-stdlib=libc++` build is
/// screened by the flags it actually builds with rather than by a guess from
/// the target triple (which does not encode the C++ standard library at all).
fn probe_libstdcxx(tool: &cc::Tool, out_dir: &Path) -> bool {
    let probe_source = out_dir.join("libstdcxx_probe.cpp");
    let probe_body = "#include <string>\n\
                      #if !defined(__GLIBCXX__)\n\
                      #error \"not libstdc++\"\n\
                      #endif\n\
                      int main() { return 0; }\n";
    if fs::write(&probe_source, probe_body).is_err() {
        return false;
    }
    tool.to_command()
        .arg("-std=c++20")
        .arg("-fsyntax-only")
        .arg(&probe_source)
        // The `#error` is the expected negative result, not build noise.
        .stderr(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

/// Return true only if `tool` can both compile+link AND run a trivial
/// `-fsanitize=address` program: a link that succeeds but whose runtime is
/// absent would otherwise fail at test time. Only reached on a native build
/// (`HOST == TARGET`), so executing the probe here is safe.
///
/// `stem` names the probe's source and binary so the C and C++ drivers —
/// which can differ in sanitizer support — get independent answers without
/// colliding in `OUT_DIR`. One probe body serves both languages (it is valid
/// C and valid C++), but the source's extension has to match `lang`: the
/// C++ tool's command carries `-Werror`, and clang++ given a `.c` input fails
/// with "treating 'c' input as 'c++' when in C++ mode, this behavior is
/// deprecated", which read as "no sanitizer" and silently stripped the
/// instrumentation from every C++ leg on macOS. `g++` compiles a `.c` input
/// as C++ without a word, which is why Linux never showed it.
fn probe_asan(tool: &cc::Tool, out_dir: &Path, stem: &str, lang: ProbeLang) -> bool {
    probe_sanitizer(tool, out_dir, stem, lang, "-fsanitize=address")
}

/// The language a sanitizer probe is compiled as, which must be the language
/// of the tool it is handed; see [`probe_asan`].
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ProbeLang {
    C,
    Cxx,
}

impl ProbeLang {
    fn source_extension(self) -> &'static str {
        match self {
            ProbeLang::C => "c",
            ProbeLang::Cxx => "cpp",
        }
    }
}

/// A leak LeakSanitizer cannot miss.
///
/// The verdict this source feeds is taken in `roundtrip.rs` at test time, not
/// here — see [`build_leak_self_check`] — so the exit code and stderr the
/// probe must produce are named there.
///
/// The hard part is REACHABILITY, not liveness. LSan scans globals, registers
/// and thread stacks as roots, so a block still pointed at by any of them is
/// correctly not a leak — parking the pointer in a global to stop the
/// optimiser eliding the allocation would make this report "LSan is broken" on
/// a working toolchain. So: allocate in a function that has RETURNED by scan
/// time, hide each pointer's value behind a barrier rather than by storing it
/// somewhere scannable, drop the reference, and overwrite the frame that held
/// it.
///
/// MANY blocks rather than one, which is load-bearing and is the calibration
/// this probe has already got wrong twice. A stale copy of the most recent
/// pointer routinely survives in a callee-saved register or an unscrubbed
/// stack slot, and LSan is then RIGHT to call that block reachable. With a
/// single allocation that one stale root hides the whole leak and the probe
/// concludes the toolchain is broken.
///
/// The probe as shipped leaks `LEAK_BLOCKS` × `LEAK_BLOCK_BYTES` = 64 blocks
/// of 1 KiB. The superseded version leaked one 64 KiB block; measured on
/// x86-64 Linux with gcc 11.4 and gcc 12.3, that one block reports nothing and
/// exits 0, two report exactly one of the two, and 64 report all 64. Whether
/// the same holds on other compilers or platforms is untested — the point is
/// only that block count, not total bytes, is what moved this probe from
/// silent to reporting on every toolchain measured.
///
/// Maintainer note: if a future toolchain reports nothing here, raise
/// `LEAK_BLOCKS` before suspecting the sanitizer — more blocks means more
/// that cannot all be pinned by the handful of stale roots a return path
/// leaves behind. `LEAK_BLOCK_BYTES` is incidental (any size a stale register
/// can point at will do); `scratch[4096]` need only exceed the frame
/// `leak_blocks` used, so it too has slack. Only after raising the count and
/// still seeing silence is "this LSan does not work" the right conclusion.
///
/// Kept in step with the pure-C examples gate's self-check
/// (`tools/ovtasks/_c_source_examples.py`, `_LEAK_SELF_CHECK_SOURCE`, which
/// carries the reciprocal note); the two drivers are separate
/// programs, so each carries its own copy.
const LEAK_SELF_CHECK_SOURCE: &str = r#"#include <stddef.h>
#include <stdlib.h>

#define LEAK_BLOCKS 64
#define LEAK_BLOCK_BYTES 1024

__attribute__((noinline)) static void leak_blocks(void)
{
    int index;

    for (index = 0; index < LEAK_BLOCKS; ++index) {
        void *block = malloc(LEAK_BLOCK_BYTES);
        if (block == NULL) {
            abort();
        }
        /* Touch it, and hide its value, so the allocation cannot be elided or
           demoted to a stack object. Neither keeps it reachable. */
        *(volatile char *)block = 1;
        __asm__ volatile("" : : "r"(block) : "memory");
        block = NULL;
        (void)block;
    }
}

/* Overwrite the frame `leak_blocks` used, so no stale copy of a pointer
   survives in stack memory LeakSanitizer scans as a root. */
__attribute__((noinline)) static void scrub_stack(void)
{
    volatile unsigned char scratch[4096];
    size_t index;

    for (index = 0; index < sizeof scratch; ++index) {
        scratch[index] = 0;
    }
}

int main(void)
{
    leak_blocks();
    scrub_stack();
    return 0;
}
"#;

/// Compile — but do not run — the LeakSanitizer self-check.
///
/// Whether the ASan runtime LINKS is a build-time fact and is settled here.
/// Whether its leak half REPORTS is a property of the machine the test runs
/// on, so the verdict is deliberately NOT taken here: `cargo:rustc-env` values
/// are baked into the test binary, and a build and a run are not guaranteed to
/// share a machine or a toolchain. A developer's `OUT_DIR` survives a
/// toolchain upgrade untouched, and a compiled test binary can be executed
/// somewhere other than where it was built. Either way a verdict recorded here
/// would answer for a host it never saw, and the test would certify
/// leak-cleanliness while observing nothing — under the very flag meant to
/// prevent that. (CI is not the motivating case: `Swatinem/rust-cache` drops
/// workspace-member `build/` and `.fingerprint/` entries before saving, so a
/// member build script re-runs each job.) So the build stage
/// only produces the probe; `roundtrip.rs` executes it each run.
///
/// Returns the probe's path, or `None` if it could not be built.
fn build_leak_self_check(tool: &cc::Tool, out_dir: &Path, stem: &str) -> Option<PathBuf> {
    let source = out_dir.join(format!("{stem}_leak_self_check.c"));
    fs::write(&source, LEAK_SELF_CHECK_SOURCE).ok()?;
    let binary = out_dir.join(format!("{stem}_leak_self_check"));
    let compiled = tool
        .to_command()
        .arg("-fsanitize=address")
        .arg("-fno-omit-frame-pointer")
        .arg(&source)
        .arg("-o")
        .arg(&binary)
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    compiled.then_some(binary)
}

/// As [`probe_asan`], for an arbitrary `-fsanitize=` selection.
fn probe_sanitizer(
    tool: &cc::Tool,
    out_dir: &Path,
    stem: &str,
    lang: ProbeLang,
    flag: &str,
) -> bool {
    let probe_source = out_dir.join(format!("{stem}_probe.{}", lang.source_extension()));
    if fs::write(&probe_source, "int main(void) { return 0; }\n").is_err() {
        return false;
    }
    let probe_binary = out_dir.join(if tool.is_like_msvc() {
        format!("{stem}_probe.exe")
    } else {
        format!("{stem}_probe")
    });
    let mut command = tool.to_command();
    if tool.is_like_msvc() {
        let msvc_flag = match flag {
            "-fsanitize=address" => "/fsanitize=address",
            _ => return false,
        };
        // As in build_task_drop_repros: without /Fo, cl drops the probe object
        // in the working directory, which for a build script is the crate root.
        command
            .current_dir(out_dir)
            .arg(msvc_flag)
            .arg(&probe_source)
            .arg(format!(
                "/Fo{}",
                out_dir.join(format!("{stem}_probe.obj")).display()
            ))
            .arg(format!("/Fe:{}", probe_binary.display()));
    } else {
        command
            .arg(flag)
            .arg(&probe_source)
            .arg("-o")
            .arg(&probe_binary);
    }
    let compiled = command
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    if !compiled {
        return false;
    }
    std::process::Command::new(&probe_binary)
        .status()
        .map(|status| status.success())
        .unwrap_or(false)
}

fn compile_inspect_fixture(include_dir: &Path, source: &Path, output: &Path) {
    let compiler = c_build(include_dir).get_compiler();
    let mut command = compiler.to_command();
    let out_dir = out_dir();

    if compiler.is_like_msvc() {
        // /LD builds a DLL; /Fo keeps the object out of the crate root.
        command
            .current_dir(&out_dir)
            .arg("/nologo")
            .arg("/std:c11")
            .arg("/LD")
            .arg("/DOVC_INSPECT_FIXTURE")
            .arg(format!("/I{}", include_dir.display()))
            .arg(source)
            .arg(format!(
                "/Fo{}",
                out_dir
                    .join("ovstorage_c_source_inspect_fixture.obj")
                    .display()
            ))
            .arg(format!("/Fe:{}", output.display()));
    } else {
        command
            .arg("-std=c99")
            .arg("-fPIC")
            .arg("-shared")
            .arg("-DOVC_INSPECT_FIXTURE")
            .arg(format!("-I{}", include_dir.display()))
            .arg(source)
            .arg("-o")
            .arg(output);
    }
    let result = command
        .output()
        .unwrap_or_else(|error| panic!("failed to invoke {}: {error}", compiler.path().display()));
    assert!(
        result.status.success(),
        "failed to build inspect fixture with {}:\n{}\n{}",
        compiler.path().display(),
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

/// Build a genuine auth-capable C plugin whose decoder helpers are linked into
/// the plugin image. The undefined-symbol check is load-bearing: it prevents
/// this fixture from passing by resolving the SDK helpers from its Rust test
/// host at `dlopen` time.
fn compile_auth_decoder_plugin_fixture(
    include_dir: &Path,
    fixture_source: &Path,
    source_dir: &Path,
    output: &Path,
) {
    const SDK_SOURCES: [&str; 4] = ["auth_credential.c", "plugin_values.c", "plat.c", "utf8.c"];
    let compiler = c_build(include_dir).get_compiler();
    let mut command = compiler.to_command();
    let out_dir = out_dir();
    let sdk_sources = SDK_SOURCES.map(|name| source_dir.join(name));

    if compiler.is_like_msvc() {
        // /LD fails on unresolved externals by default. `current_dir` keeps
        // each source's object out of the crate root; a single `/Fo<file>` is
        // invalid when cl compiles this multi-source link. The fixture source
        // exports only the plugin handshake plus its test probe.
        command
            .current_dir(&out_dir)
            .arg("/nologo")
            .arg("/std:c11")
            .arg("/LD")
            .arg("/W4")
            .arg("/WX")
            .arg(format!("/I{}", include_dir.display()))
            .arg(fixture_source)
            .args(&sdk_sources)
            .arg(format!("/Fe:{}", output.display()));
    } else {
        command
            .arg("-std=c99")
            .arg("-fPIC")
            .arg("-shared")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg("-D_POSIX_C_SOURCE=200809L")
            .arg("-D_XOPEN_SOURCE=700")
            .arg("-D_FILE_OFFSET_BITS=64")
            .arg(format!("-I{}", include_dir.display()))
            .arg(fixture_source)
            .args(&sdk_sources);
        let target_os = std::env::var("CARGO_CFG_TARGET_OS");
        if target_os.as_deref() == Ok("macos") {
            command.arg("-Wl,-undefined,error");
        } else {
            command.arg("-Wl,--no-undefined");
        }
        command.arg("-o").arg(output).arg("-pthread");
        if target_os.as_deref() != Ok("macos") {
            command.arg("-ldl");
        }
    }
    let result = command
        .output()
        .unwrap_or_else(|error| panic!("failed to invoke {}: {error}", compiler.path().display()));
    assert!(
        result.status.success(),
        "failed to build bundled C auth decoder plugin with {}:\n{}\n{}",
        compiler.path().display(),
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}

fn compile_plugin_fixture(include_dir: &Path, source: &Path, output: &Path, object_stem: &str) {
    let compiler = c_build(include_dir).get_compiler();
    let mut command = compiler.to_command();
    let out_dir = out_dir();
    if compiler.is_like_msvc() {
        command
            .current_dir(&out_dir)
            .arg("/nologo")
            .arg("/std:c11")
            .arg("/LD")
            .arg("/W4")
            .arg("/WX")
            .arg(format!("/I{}", include_dir.display()))
            .arg(source)
            .arg(format!(
                "/Fo{}",
                out_dir.join(format!("{object_stem}.obj")).display()
            ))
            .arg(format!("/Fe:{}", output.display()));
    } else {
        command
            .arg("-std=c99")
            .arg("-fPIC")
            .arg("-shared")
            .arg("-Wall")
            .arg("-Wextra")
            .arg("-Werror")
            .arg(format!("-I{}", include_dir.display()))
            .arg(source)
            .arg("-o")
            .arg(output);
    }
    let result = command
        .output()
        .unwrap_or_else(|error| panic!("failed to invoke {}: {error}", compiler.path().display()));
    assert!(
        result.status.success(),
        "failed to build plugin fixture {object_stem} with {}:\n{}\n{}",
        compiler.path().display(),
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
}
