# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""The workspace test recipe must consume the libraries staging produces."""

import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import _repo
import _test_plugins


@pytest.fixture(scope="module")
def gnu_make() -> str:
    executable = shutil.which("make")
    if executable is None:
        pytest.skip("GNU Make 4 or newer is required")
    version = subprocess.run(
        [executable, "--version"], text=True, capture_output=True, check=False
    )
    match = re.search(r"^GNU Make (\d+)\.", version.stdout, re.MULTILINE)
    if version.returncode != 0 or match is None or int(match.group(1)) < 4:
        pytest.skip("GNU Make 4 or newer is required")
    return executable


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
@pytest.mark.parametrize("target", ["test", "test-ci", "clippy"])
def test_make_plugin_overrides_match_staging(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, platform: str, target: str, gnu_make: str
) -> None:
    root = tmp_path / "checkout with spaces"
    # Only the filename probe runs: make prints the recipe without building.
    probe = tmp_path / "platform_python.py"
    probe.write_text(
        f"import sys\nsys.platform = {platform!r}\nexec(sys.argv[2])\n",
        encoding="utf-8",
    )
    result = subprocess.run(
        [
            gnu_make, "--no-print-directory", "-sn", "-f", "Makefile",
            target, f"CURDIR={root}", f'PYTHON="{sys.executable}" "{probe}"',
        ],
        cwd=_repo.repo_root(),
        text=True,
        capture_output=True,
        check=True,
    )
    directories = dict(
        word.split("=", 1)
        for word in shlex.split(result.stdout)
        if "_TEST_PLUGIN_DIR_OVERRIDE=" in word
    )
    assert directories == {
        f"OVSTORAGE_{host.upper()}_TEST_PLUGIN_DIR_OVERRIDE": str(
            root / _test_plugins.STAGING_SUBDIR / host
        )
        for host in ("broker", "rest")
    }
    overrides = dict(
        word.split("=", 1)
        for word in shlex.split(result.stdout)
        if "_SO_OVERRIDE=" in word
    )
    monkeypatch.setattr(sys, "platform", platform)
    assert Path(overrides.pop("OVSTORAGE_EXAMPLE_PLUGIN_RUST_SO_OVERRIDE")) == (
        _test_plugins.staged_example_so(root)
    )
    if target == "clippy":
        assert not overrides
        assert "build_test_plugins.py" not in result.stdout
        return
    assert len(overrides) == 7
    for name, path in overrides.items():
        kind = name.removeprefix("OVSTORAGE_").removesuffix("_PLUGIN_SO_OVERRIDE").lower()
        stem = f"ovstorage_plugin_{kind}"
        assert stem in _test_plugins.STAGED_V2_STEMS
        assert Path(path) == root / _test_plugins.STAGING_SUBDIR / _repo.dll_filename(stem)


@pytest.mark.parametrize("probe_body", ["raise SystemExit(1)", "pass"])
def test_make_reports_an_unavailable_plugin_filename(
    tmp_path: Path, gnu_make: str, probe_body: str
) -> None:
    probe = tmp_path / "empty_probe.py"
    probe.write_text(probe_body + "\n", encoding="utf-8")
    result = subprocess.run(
        [
            gnu_make, "--no-print-directory", "-sn", "-f", "Makefile", "-f", "-",
            "print-test-env", f'PYTHON="{sys.executable}" "{probe}"',
        ],
        input="print-test-env:\n\t$(TEST_ENV) cargo test --workspace\n",
        cwd=_repo.repo_root(),
        text=True,
        capture_output=True,
        check=False,
    )
    assert result.returncode != 0
    assert "Cannot determine test plugin filenames; check PYTHON=" in result.stderr
    assert "_SO_OVERRIDE=" not in result.stdout


def test_windows_staging_builds_watch_topology_dll(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.delenv("CC", raising=False)
    monkeypatch.setattr(_test_plugins, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(_test_plugins, "STAGED_V2_STEMS", ())
    monkeypatch.setattr(_test_plugins, "REMOTE_FIXTURE_STEMS", {})
    monkeypatch.setattr(_test_plugins, "_stage_cpp_driver", lambda *_: None)
    monkeypatch.setattr(
        _test_plugins,
        "_stage_c_driver",
        lambda *_: pytest.fail("the POSIX handoff driver cannot build on Windows"),
    )
    profile = tmp_path / "target" / "debug"
    profile.mkdir(parents=True)
    (profile / _repo.dll_filename(_test_plugins.EXAMPLE_PLUGIN_STEM)).touch()
    source_dir = tmp_path / _test_plugins.C_SOURCE_DIR / "src"
    source_dir.mkdir(parents=True)
    runtime_source = source_dir / "runtime.c"
    runtime_source.touch()
    commands: list[list[str]] = []
    fixture = _test_plugins.staged_c_source_fixture_so(tmp_path)

    def run(command: list[str], *, cwd: Path, label: str) -> None:
        commands.append(command)
        if command[0] == "cargo":
            return
        assert command[0] == "cl"
        assert {"/LD", "/MD", "/std:c11", "/DOVC_WATCH_TOPOLOGY_DLL"}.issubset(command)
        assert str(runtime_source) in command
        assert str(tmp_path / _test_plugins.C_SOURCE_WATCH_TOPOLOGY_SRC) in command
        assert str(tmp_path / _test_plugins.C_SOURCE_WATCH_DEFAULTS_SRC) in command
        assert str(tmp_path / _test_plugins.C_SOURCE_PRODUCER_SRC) not in command
        assert f"/Fe:{fixture}" in command
        assert cwd != tmp_path
        assert cwd.is_dir()
        assert not any(flag in command for flag in ("-lpthread", "-ldl", "-fPIC"))
        fixture.touch()

    monkeypatch.setattr(_test_plugins, "run", run)
    _test_plugins.stage()
    assert fixture.name == "ovsx_c_source_handoff_fixture.dll"
    assert fixture.exists()
    assert sum(command[0] == "cl" for command in commands) == 1
