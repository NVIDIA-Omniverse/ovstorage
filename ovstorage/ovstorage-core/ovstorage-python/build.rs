// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::ffi::OsStr;
use std::path::Path;

fn main() {
    // The extension leaves the CPython symbols for the host interpreter to resolve at load.
    // Linux links that by default; macOS needs `-undefined dynamic_lookup`, which maturin adds
    // but the workspace `cargo build` in `make dist` does not. A no-op on other targets.
    pyo3_build_config::add_extension_module_link_args();

    println!("cargo:rerun-if-env-changed=PYO3_PYTHON");
    if std::env::var_os("CARGO_FEATURE_NO_EXTENSION_MODULE_LINK").is_some()
        && std::env::var("CARGO_CFG_TARGET_FAMILY").as_deref() == Ok("unix")
    {
        let python = std::env::var_os("PYO3_PYTHON").unwrap_or_else(|| "python3".into());
        if !Path::new(&python).is_absolute() {
            // A relative name, the default `python3` included, is found through PATH, so a
            // different PATH can select another interpreter. Cargo reuses a run that only
            // warned just as it reuses one that linked; without this, fixing PATH would
            // leave the warning, and the missing link arguments, in place.
            println!("cargo:rerun-if-env-changed=PATH");
        }
        // `--all-features` (clippy, rustdoc) turns the feature on without ever linking, so a
        // missing or static interpreter must not fail those builds. Linking the test executable
        // without these arguments still fails, on the undefined CPython symbols.
        if let Err(reason) = link_libpython_into_tests(&python) {
            println!("cargo:warning=ovstorage-python: the rust-unit tests will not link: {reason}");
        }
    }
}

/// Probes the interpreter the opt-in `rust-unit` executable embeds and emits the link
/// arguments it needs.
///
/// PyO3's abi3 workspace config deliberately avoids probing Python. Only that native test
/// executable needs a host libpython, and `rustc-link-arg-tests` leaves the wheel's cdylib
/// linkage untouched.
fn link_libpython_into_tests(python: &OsStr) -> Result<(), String> {
    if std::env::var("HOST").ok() != std::env::var("TARGET").ok() {
        return Err("a cross build cannot link the host interpreter".to_owned());
    }
    let python_name = python.to_string_lossy();
    let advice = "set PYO3_PYTHON to a CPython 3.10+ built with a shared libpython";
    let config =
        pyo3_build_config::InterpreterConfig::from_interpreter(python).map_err(|error| {
            format!("{python_name} is not a usable interpreter ({error}); {advice}")
        })?;
    if !config.shared {
        return Err(format!("{python_name} has no shared libpython; {advice}"));
    }
    let name = config
        .lib_name
        .ok_or_else(|| format!("{python_name} reports no library name; {advice}"))?;
    if let Some(dir) = config.lib_dir {
        println!("cargo:rustc-link-search=native={dir}");
        // Cargo puts only link-search directories inside the target directory on the loader
        // path when it runs a test. An interpreter that keeps its libpython elsewhere (uv,
        // pyenv, Homebrew, conda) needs an rpath, and only the test executable gets one.
        println!("cargo:rustc-link-arg-tests=-Wl,-rpath,{dir}");
    }
    println!("cargo:rustc-link-arg-tests=-l{name}");
    Ok(())
}
