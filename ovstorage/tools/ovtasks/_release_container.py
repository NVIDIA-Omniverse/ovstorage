# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Link Linux release archives on Ubuntu 22.04 (glibc 2.35).

The Ubuntu 24.04 runners use glibc 2.39, so an ELF linked on the host can
require up to GLIBC_2.39.
"""

from __future__ import annotations

import os
from collections.abc import Mapping, Sequence
from pathlib import Path

from _repo import TaskError, require_tool, run

IMAGE = (
    "buildpack-deps:jammy@"
    "sha256:f6888b4f81536129570b713b5c873e20e2df77172aaf485eda18b9226216cc9d"
)
_BUILD_ENV = (
    "RUSTFLAGS",
    "RUST_BACKTRACE",
    "CARGO_INCREMENTAL",
    "CARGO_TERM_COLOR",
    "CI",
    "GITHUB_ACTIONS",
)


def docker_command(
    root: Path,
    cargo_home: Path,
    rustup_home: Path,
    uid: int,
    gid: int,
    cargo_args: Sequence[str],
    environ: Mapping[str, str],
) -> list[str]:
    command = ["docker", "run", "--rm", "--init", "--network", "none", "--user", f"{uid}:{gid}"]
    # Cargo fingerprints share these paths with the subsequent host wheel build.
    for path in (root, cargo_home, rustup_home):
        command.extend(["--volume", f"{path}:{path}"])
    command.extend(["--workdir", str(root)])
    build_env = {
        "CARGO_HOME": str(cargo_home),
        "RUSTUP_HOME": str(rustup_home),
        "HOME": "/tmp",
        "PATH": f"{cargo_home}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        # Nested Cargo invocations in build scripts inherit offline mode.
        "CARGO_NET_OFFLINE": "true",
    }
    build_env.update((key, environ[key]) for key in _BUILD_ENV if key in environ)
    for key, value in build_env.items():
        command.extend(["-e", f"{key}={value}"])
    return [*command, IMAGE, *cargo_args]


def cargo_build(root: Path, cargo_args: Sequence[str]) -> None:
    require_tool("docker", "Docker Engine")
    root = root.resolve()
    cargo_home = (root / Path(os.environ.get("CARGO_HOME", "~/.cargo")).expanduser()).resolve()
    rustup_home = (root / Path(os.environ.get("RUSTUP_HOME", "~/.rustup")).expanduser()).resolve()
    cargo_proxy = cargo_home / "bin" / "cargo"
    if not cargo_proxy.is_file():
        raise TaskError(f"missing {cargo_proxy}; Linux release builds require a rustup-managed toolchain")

    run(
        ["cargo", "fetch"],
        cwd=root,
        env={"CARGO_HOME": str(cargo_home), "RUSTUP_HOME": str(rustup_home)},
        label="cargo fetch",
    )
    run(
        docker_command(
            root, cargo_home, rustup_home, os.getuid(), os.getgid(), cargo_args, os.environ
        ),
        label="Linux release archive cargo build",
    )
