# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""ThreadSanitizer-instrumented builds of the core, cache and azure plugins.

A host that is built with ``-fsanitize=thread`` and loads the shipped plugin
cdylibs sees every Rust atomic, every Tokio hand-off and std's own locking as
plain memory traffic, because none of it is instrumented -- so a TSan host
cannot tell a real race on the plugin side of the ABI from a false positive.
This builds the three cdylibs with ``-Zsanitizer=thread`` on a date-pinned
nightly, with ``-Zbuild-std`` so std is instrumented too, into
``target/tsan/``, and stages them under ``target/tsan/plugins/`` beside the
TSan runtime archive they were instrumented against and the suppressions
file (``tools/tsan/suppressions.txt``) a host needs for the bundled SQLite
and for one epoll hand-off inside Tokio that the TSan runtime does not model.

``test`` then runs the plugins' own Rust tests under the same instrumentation
and a TSan-built pure-C host (``tools/tsan/plugin_host.c``) that loads the
staged cdylibs, drives a cache/alias/retry/router Stack over ``file`` (and
Azurite, when ``OVSTORAGE_AZURITE_ENDPOINT`` is set) to completion, and shuts
it down.

The instrumented cdylibs leave every ``__tsan_*`` symbol undefined: the host
process supplies the runtime. Current LLVM instrumentation calls
``__tsan_memcpy``, ``__tsan_memmove`` and ``__tsan_memset``, which the
``libtsan`` of GCC 11 and 12 does not export, so the C host here links the
nightly's own runtime archive rather than its compiler's ``libtsan``.

Linux only: ``-Zsanitizer=thread`` supports x86_64 and aarch64 Linux among
the platforms this repository ships.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

from _repo import (
    TaskError,
    c_type_mismatch_errors,
    capture,
    eprint,
    repo_root,
    run,
)

# The nightly every instrumented artifact is built with. Instrumentation and
# runtime must come from the same LLVM, and `-Zbuild-std` compiles std from
# this toolchain's `rust-src`, so moving it is a deliberate bump: change the
# date, run `make tsan-toolchain test-tsan-plugins`, and fix what the newer
# nightly reports or refuses to build.
TOOLCHAIN = "nightly-2026-09-28"

# Separate from `target/` so instrumented and uninstrumented artifacts never
# share a fingerprint, and so `make test` never dlopens an instrumented plugin.
TARGET_SUBDIR = "target/tsan"
STAGING_SUBDIR = "target/tsan/plugins"
HOST_BUILD_SUBDIR = "target/tsan/host"

# Package -> cdylib stem of each plugin the issue's hosts load.
PLUGIN_PACKAGES = {
    "ovstorage-plugin-core-abi": "ovstorage_plugin_core",
    "ovstorage-plugin-cache-abi": "ovstorage_plugin_cache",
    "ovstorage-plugin-azure": "ovstorage_plugin_azure",
}

# The crates behind those cdylibs whose own tests run instrumented. The ABI
# crates are thin `ovstorage_layer_plugin!` exports with no tests of their
# own; the behavior lives here.
TEST_PACKAGES = (
    "ovstorage-plugin-core",
    "ovstorage-plugin-cache",
    "ovstorage-cache",
    "ovstorage-plugin-azure",
)
# `ovstorage-plugin-cache`'s tests need its seams, which reach into
# `ovstorage-cache`.
TEST_FEATURES = "ovstorage-plugin-cache/test-seams,ovstorage-cache/test-seams"

HOST_SOURCE = "tools/tsan/plugin_host.c"
SUPPRESSIONS_SOURCE = "tools/tsan/suppressions.txt"
SUPPRESSIONS_NAME = "tsan-suppressions.txt"
C_SOURCE_DIR = "ovstorage-c-source"
HOST_STEM = "ovstorage_tsan_plugin_host"

# Every report is printed, not just the first, and the exit status still
# fails the run (the runtime's default `exitcode` is 66).
DEFAULT_TSAN_OPTIONS = "halt_on_error=0 second_deadlock_stack=1"

_RUST_TARGETS = {
    "x86_64": "x86_64-unknown-linux-gnu",
    "aarch64": "aarch64-unknown-linux-gnu",
}


def rust_target() -> str:
    """The Linux target triple to instrument for this host."""
    if not sys.platform.startswith("linux"):
        raise TaskError(
            "the ThreadSanitizer plugin build is Linux-only: -Zsanitizer=thread "
            "has no Windows or macOS cdylib support this repository uses"
        )
    machine = os.uname().machine
    try:
        return _RUST_TARGETS[machine]
    except KeyError:
        raise TaskError(f"no ThreadSanitizer Rust target for machine {machine!r}") from None


def tsan_options(root: Path) -> str:
    """The runtime options every instrumented process here runs with.

    The checked-in suppressions always apply; a caller's own ``TSAN_OPTIONS``
    is appended, and the sanitizer runtime lets a later flag override an
    earlier one."""
    options = f"{DEFAULT_TSAN_OPTIONS} suppressions='{root / SUPPRESSIONS_SOURCE}'"
    extra = os.environ.get("TSAN_OPTIONS", "").strip()
    return f"{options} {extra}" if extra else options


def cargo_env(target: str) -> dict[str, str]:
    """Environment for every instrumented cargo invocation.

    Both Cargo flag variables are replaced rather than extended; Cargo gives
    ``CARGO_ENCODED_RUSTFLAGS`` precedence over ``RUSTFLAGS``. With ``--target``
    the Rust sanitizer flag reaches only target artifacts, so build scripts and
    proc-macros stay uninstrumented, as they must. It also drops an ambient
    ``-D warnings``:
    the nightly's newer lints are not what this build gates on, and the
    stable ``clippy`` job already holds the warning line.

    The C and C++ compiled through the `cc` crate -- the bundled SQLite among
    them -- is instrumented through the per-target ``CFLAGS_<triple>`` /
    ``CXXFLAGS_<triple>`` variables, leaving plain ``CFLAGS`` untouched.
    Host-side C built through `cc` also receives these flags when the host
    and target triples match."""
    triple = target.replace("-", "_")
    return {
        "RUSTFLAGS": "-Zsanitizer=thread",
        "CARGO_ENCODED_RUSTFLAGS": "-Zsanitizer=thread",
        "RUSTDOCFLAGS": "-Zsanitizer=thread",
        f"CFLAGS_{triple}": "-fsanitize=thread",
        f"CXXFLAGS_{triple}": "-fsanitize=thread",
        "TSAN_OPTIONS": tsan_options(repo_root()),
    }


def cargo_args(subcommand: str, target: str, root: Path) -> list[str]:
    return [
        "cargo",
        f"+{TOOLCHAIN}",
        subcommand,
        "-Zbuild-std",
        "--target",
        target,
        "--target-dir",
        str(root / TARGET_SUBDIR),
        "--locked",
    ]


def runtime_archive(target: str) -> Path:
    """The nightly's TSan runtime, which the instrumented code was built for."""
    libdir = capture(
        ["rustc", f"+{TOOLCHAIN}", "--print", "target-libdir", "--target", target]
    ).strip()
    archive = Path(libdir) / "librustc-nightly_rt.tsan.a"
    if not archive.exists():
        raise TaskError(f"{TOOLCHAIN} ships no ThreadSanitizer runtime at {archive}")
    return archive


def _toolchain_is_installed() -> bool:
    """Whether the pinned nightly is already installed.

    `rustup run TOOLCHAIN ...` (and `cargo +TOOLCHAIN`) auto-install a missing
    toolchain on rustup 1.28+, with the default profile and no `rust-src`, so
    probing that way never reaches the guard below and instead fails later in
    `-Zbuild-std` with a worse message. `rustup toolchain list` never installs.
    Each line carries the host-triple suffix and may end in ` (default)` /
    ` (active)`, so match the toolchain with or without that suffix."""
    names = [
        line.split()[0]
        for line in capture(["rustup", "toolchain", "list"]).splitlines()
        if line.strip()
    ]
    return any(name == TOOLCHAIN or name.startswith(f"{TOOLCHAIN}-") for name in names)


def _has_rust_src() -> bool:
    """Whether the pinned nightly carries `rust-src`, which `-Zbuild-std`
    compiles std from. An auto-installed or minimal-profile toolchain lacks it."""
    return any(
        line.split()[0] == "rust-src"
        for line in capture(
            ["rustup", "component", "list", "--toolchain", TOOLCHAIN, "--installed"]
        ).splitlines()
        if line.strip()
    )


def _require_toolchain() -> None:
    if shutil.which("rustup") is None:
        raise TaskError("rustup is required to select the pinned nightly")
    if not _toolchain_is_installed() or not _has_rust_src():
        raise TaskError(
            f"{TOOLCHAIN} with rust-src is not installed; run `make tsan-toolchain` first"
        )


def install_toolchain() -> None:
    run(
        [
            "rustup",
            "toolchain",
            "install",
            TOOLCHAIN,
            "--profile",
            "minimal",
            "--component",
            "rust-src",
        ],
        label=f"rustup toolchain install {TOOLCHAIN}",
    )


def build() -> Path:
    """Build and stage the instrumented cdylibs; return the staging dir."""
    root = repo_root()
    target = rust_target()
    _require_toolchain()
    args = cargo_args("build", target, root)
    for package in PLUGIN_PACKAGES:
        args += ["-p", package]
    run(args, cwd=root, env=cargo_env(target), label="cargo build (TSan plugins)")

    staging = root / STAGING_SUBDIR
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    profile_dir = root / TARGET_SUBDIR / target / "debug"
    for stem in PLUGIN_PACKAGES.values():
        built = profile_dir / f"lib{stem}.so"
        if not built.exists():
            raise TaskError(f"expected instrumented plugin missing: {built}")
        shutil.copy2(built, staging / built.name)
    archive = runtime_archive(target)
    shutil.copy2(archive, staging / archive.name)
    shutil.copy2(root / SUPPRESSIONS_SOURCE, staging / SUPPRESSIONS_NAME)
    print(f"ThreadSanitizer plugins ({TOOLCHAIN}) staged in {staging}")
    return staging


def test_rust() -> None:
    root = repo_root()
    target = rust_target()
    args = cargo_args("test", target, root)
    for package in TEST_PACKAGES:
        args += ["-p", package]
    # Run library unit and integration tests. Doctests do not build under
    # `-Zbuild-std` with an explicit `--target` on a stable doctest runner.
    # `--no-fail-fast`: one crate's report must not hide whether the others
    # are clean.
    args += ["--features", TEST_FEATURES, "--lib", "--tests", "--no-fail-fast"]
    run(args, cwd=root, env=cargo_env(target), label="cargo test (TSan plugin crates)")


def build_host(staging: Path) -> Path:
    """Compile the pure-C host with `-fsanitize=thread` and link it against
    the staged nightly runtime; return the executable."""
    root = repo_root()
    cc = os.environ.get("CC", "cc")
    source_root = root / C_SOURCE_DIR
    sources = sorted((source_root / "src").glob("*.c"))
    if not sources:
        raise TaskError(f"pure-C source set is empty: {source_root / 'src'}")
    sources.append(root / HOST_SOURCE)
    mismatch_errors = c_type_mismatch_errors(cc)

    build_dir = root / HOST_BUILD_SUBDIR
    if build_dir.exists():
        shutil.rmtree(build_dir)
    build_dir.mkdir(parents=True)
    objects = []
    for index, source in enumerate(sources):
        # Two TUs may share a basename across directories.
        obj = build_dir / f"{index:02d}-{source.stem}.o"
        run(
            [
                cc,
                "-std=c99",
                "-Wall",
                "-Wextra",
                *mismatch_errors,
                "-g",
                "-O1",
                "-fPIE",
                "-fsanitize=thread",
                "-D_POSIX_C_SOURCE=200809L",
                "-D_XOPEN_SOURCE=700",
                "-D_FILE_OFFSET_BITS=64",
                "-I",
                str(source_root / "include"),
                "-I",
                str(source_root / "src"),
                "-c",
                str(source),
                "-o",
                str(obj),
            ],
            cwd=root,
            label=f"cc -fsanitize=thread {source.name}",
        )
        objects.append(str(obj))

    archive = next(staging.glob("librustc-*_rt.tsan.a"), None)
    if archive is None:
        raise TaskError(f"no staged ThreadSanitizer runtime in {staging}")
    host = build_dir / HOST_STEM
    # Linked without `-fsanitize=thread`, which would pull in the compiler's
    # own libtsan beside the nightly's. `--whole-archive` keeps every runtime
    # entry point, and `--export-dynamic` publishes them to the dlopened
    # plugins, whose `__tsan_*` references are all undefined.
    run(
        [
            cc,
            "-pie",
            "-o",
            str(host),
            *objects,
            "-Wl,--whole-archive",
            str(archive),
            "-Wl,--no-whole-archive",
            "-Wl,--export-dynamic",
            "-lpthread",
            "-ldl",
            "-lm",
            "-lrt",
            "-lstdc++",
        ],
        cwd=root,
        label="link TSan plugin host",
    )
    return host


def test_host(staging: Path) -> None:
    host = build_host(staging)
    env = {"TSAN_OPTIONS": tsan_options(repo_root())}
    run([str(host), str(staging)], env=env, label="TSan plugin host round trip")


def test() -> None:
    staging = build()
    test_rust()
    test_host(staging)
    eprint(f"ThreadSanitizer plugin legs passed on {TOOLCHAIN}")
