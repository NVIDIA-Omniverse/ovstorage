# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for building Linux release archives inside the pinned Jammy image."""

import os
import re
from pathlib import Path
from unittest.mock import Mock

import pytest

import _dist
import _release_container as container
from _repo import TaskError


def test_jammy_image_is_digest_pinned() -> None:
    assert re.fullmatch(r"buildpack-deps:jammy@sha256:[0-9a-f]{64}", container.IMAGE)


def test_docker_command(tmp_path: Path) -> None:
    root, cargo, rustup = (tmp_path / name for name in ("source tree", "cargo", "rustup"))
    forwarded = {
        "RUSTFLAGS": "-D warnings",
        "RUST_BACKTRACE": "1",
        "CARGO_INCREMENTAL": "0",
        "CARGO_TERM_COLOR": "always",
        "CI": "true",
        "GITHUB_ACTIONS": "true",
    }
    environ = {
        **forwarded,
        "GITHUB_TOKEN": "secret",
        "OVSTORAGE_REQUIRE_CPP20": "1",
        "CARGO_NET_OFFLINE": "false",
        "PATH": "/host/bin",
    }
    args = ["cargo", "build", "--release", "--workspace"]
    command = container.docker_command(root, cargo, rustup, 123, 456, args, environ)

    assert command[:8] == ["docker", "run", "--rm", "--init", "--network", "none", "--user", "123:456"]
    assert command[command.index("--workdir") + 1] == str(root)
    assert [command[i + 1] for i, arg in enumerate(command) if arg == "--volume"] == [
        f"{path}:{path}" for path in (root, cargo, rustup)
    ]
    assert {command[i + 1] for i, arg in enumerate(command) if arg == "-e"} == {
        f"CARGO_HOME={cargo}",
        f"RUSTUP_HOME={rustup}",
        "HOME=/tmp",
        f"PATH={cargo}/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "CARGO_NET_OFFLINE=true",
        *(f"{key}={value}" for key, value in forwarded.items()),
    }
    assert command[command.index(container.IMAGE):] == [container.IMAGE, *args]


@pytest.mark.parametrize("default_homes", [True, False])
def test_cargo_build_fetches_before_running_docker(tmp_path, monkeypatch, default_homes):
    if default_homes:
        monkeypatch.setenv("HOME", str(tmp_path))
        monkeypatch.setenv("USERPROFILE", str(tmp_path))
        monkeypatch.delenv("CARGO_HOME", raising=False)
        monkeypatch.delenv("RUSTUP_HOME", raising=False)
        cargo, rustup = tmp_path / ".cargo", tmp_path / ".rustup"
    else:
        cargo, rustup = tmp_path / "custom-cargo", tmp_path / "custom-rustup"
        monkeypatch.setenv("CARGO_HOME", str(cargo))
        monkeypatch.setenv("RUSTUP_HOME", str(rustup))
    (cargo / "bin").mkdir(parents=True)
    (cargo / "bin" / "cargo").touch()
    monkeypatch.setattr(os, "getuid", lambda: 42, raising=False)
    monkeypatch.setattr(os, "getgid", lambda: 17, raising=False)
    require_tool, run = Mock(), Mock()
    monkeypatch.setattr(container, "require_tool", require_tool)
    monkeypatch.setattr(container, "run", run)
    args = ["cargo", "build", "--release", "--workspace"]

    container.cargo_build(tmp_path, args)

    assert require_tool.call_args.args[0] == "docker"
    fetch, build = run.call_args_list
    assert fetch.args == (["cargo", "fetch"],)
    assert fetch.kwargs["cwd"] == tmp_path
    assert build.args == (container.docker_command(tmp_path, cargo, rustup, 42, 17, args, os.environ),)


def test_cargo_build_requires_cargo_proxy(tmp_path, monkeypatch):
    monkeypatch.setenv("CARGO_HOME", str(tmp_path))
    monkeypatch.setattr(container, "require_tool", Mock())
    run = Mock()
    monkeypatch.setattr(container, "run", run)

    with pytest.raises(TaskError, match="rustup-managed toolchain"):
        container.cargo_build(tmp_path, ["cargo", "build"])
    run.assert_not_called()


@pytest.mark.parametrize("release", [True, False])
def test_archive_build_routes_by_platform(tmp_path, monkeypatch, release):
    native, docker = Mock(), Mock()
    monkeypatch.setattr(_dist, "_cargo_build", native)
    monkeypatch.setattr(container, "cargo_build", docker)

    _dist._build_for_archive(tmp_path, release, {"os": "Linux"})
    args = ["cargo", "build", "--release", "--workspace"] if release else ["cargo", "build", "--workspace"]
    docker.assert_called_once_with(tmp_path, args)
    native.assert_not_called()

    docker.reset_mock()
    _dist._build_for_archive(tmp_path, release, {"os": "Windows"})
    native.assert_called_once_with(tmp_path, release)
    docker.assert_not_called()
