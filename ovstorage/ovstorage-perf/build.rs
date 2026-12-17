// SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
// SPDX-License-Identifier: Apache-2.0

use std::env;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let host = env::var("HOST").unwrap();
    let target = env::var("TARGET").unwrap();
    println!("cargo:rustc-env=OVSTORAGE_PERF_HOST={host}");
    println!("cargo:rustc-env=OVSTORAGE_PERF_TARGET={target}");
    println!("cargo:rustc-check-cfg=cfg(ovstorage_perf_native)");
    if host == target {
        println!("cargo:rustc-cfg=ovstorage_perf_native");
    }
}
