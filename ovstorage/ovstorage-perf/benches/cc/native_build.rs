// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::error::Error;
use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};

fn native_build(include_dir: &Path, out_dir: &Path) -> cc::Build {
    let mut build = cc::Build::new();
    build
        .cargo_metadata(false)
        .cargo_output(false)
        .out_dir(out_dir)
        .host(env!("OVSTORAGE_PERF_HOST"))
        .target(env!("OVSTORAGE_PERF_TARGET"))
        .include(include_dir)
        .define("_POSIX_C_SOURCE", "200809L")
        .define("_XOPEN_SOURCE", "700")
        .define("_FILE_OFFSET_BITS", "64")
        .warnings(true)
        .extra_warnings(true)
        .opt_level(2);
    build
}

pub(super) fn build_binary(out_dir: &Path, source: &str) -> Result<PathBuf, Box<dyn Error>> {
    let package = Path::new(env!("CARGO_MANIFEST_DIR"));
    let runtime = package.parent().unwrap().join("ovstorage-c-source");
    let source_dir = runtime.join("src");
    let include_dir = runtime.join("include");
    let mut sources = Vec::new();
    for entry in fs::read_dir(source_dir)? {
        let path = entry?.path();
        if path.extension() == Some(OsStr::new("c")) {
            sources.push(path);
        }
    }
    if sources.is_empty() {
        return Err("no C runtime sources found".into());
    }
    sources.sort();
    native_build(&include_dir, out_dir)
        .std("c99")
        .files(sources)
        .try_compile("ovstorage_c_source")?;

    let binary = out_dir.join(
        Path::new(source)
            .file_stem()
            .ok_or("native benchmark source has no file stem")?,
    );
    let output = native_build(&include_dir, out_dir)
        .cpp(true)
        .std("c++17")
        .warnings_into_errors(true)
        .try_get_compiler()?
        .to_command()
        .arg(package.join("benches/cc").join(source))
        .arg(out_dir.join("libovstorage_c_source.a"))
        .arg("-o")
        .arg(&binary)
        .args(["-lpthread", "-ldl"])
        .output()?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!("C++17 compile/link returned {}:\n{stderr}", output.status).into());
    }
    Ok(binary)
}
