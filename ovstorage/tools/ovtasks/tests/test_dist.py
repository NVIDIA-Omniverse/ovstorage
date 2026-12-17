# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for production and test-only plugin distribution staging."""

import re
from pathlib import Path

import pytest

import _dist
import _release_platforms
import _repo
import _test_plugins

REPO = Path(__file__).parents[3]


def test_production_plugins_exclude_the_test_fixture() -> None:
    assert "ovstorage-plugin-test-abi" not in _dist.PLUGINS
    assert _dist.TEST_PLUGINS == ("ovstorage-plugin-test-abi",)
    assert set(_dist.PLUGINS).isdisjoint(_dist.TEST_PLUGINS)
    assert _dist.WHEEL_PLUGINS == _dist.PLUGINS
    assert _dist.PLUGINS_DIR == "plugins"
    assert _dist.TEST_PLUGINS_DIR == "test-plugins"
    assert _dist.TEST_PLUGINS_DIR != _dist.PLUGINS_DIR
    assert Path(_dist.PLUGINS_DIR) not in Path(_dist.TEST_PLUGINS_DIR).parents
    assert _dist.PLUGINS_DIR in _dist.DIST_DIRECTORIES
    assert _dist.TEST_PLUGINS_DIR in _dist.DIST_DIRECTORIES


def test_every_production_plugin_is_staged_for_the_tests() -> None:
    # The Rust conformance suites enumerate the staged plugins, so a plugin
    # that ships must reach them.
    released = {
        _dist.PLUGIN_ARTIFACT_STEMS.get(package, package.replace("-", "_"))
        for package in _dist.PLUGINS
    }
    assert released == set(_test_plugins.STAGED_V2_STEMS)
    assert set(_dist.PLUGINS) <= set(_test_plugins.PLUGINS)


def test_copy_plugins_keeps_the_test_fixture_out_of_plugins(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    for package in _dist.PLUGINS + _dist.TEST_PLUGINS:
        name = _dist.plugin_filename(package)
        (target / name).write_bytes(b"\x7fELF" + name.encode())
    dist = tmp_path / "dist"

    _dist._copy_plugins(target, dist)

    assert sorted(path.name for path in (dist / _dist.PLUGINS_DIR).iterdir()) == sorted(
        _dist.plugin_filename(package) for package in _dist.PLUGINS
    )
    assert sorted(path.name for path in (dist / _dist.TEST_PLUGINS_DIR).iterdir()) == sorted(
        _dist.plugin_filename(package) for package in _dist.TEST_PLUGINS
    )
    fixture = _dist.plugin_filename("ovstorage-plugin-test-abi")
    assert not (dist / _dist.PLUGINS_DIR / fixture).exists()
    for directory, packages in (
        (_dist.PLUGINS_DIR, _dist.PLUGINS),
        (_dist.TEST_PLUGINS_DIR, _dist.TEST_PLUGINS),
    ):
        for package in packages:
            name = _dist.plugin_filename(package)
            assert (dist / directory / name).read_bytes() == b"\x7fELF" + name.encode()


def test_copy_plugins_fails_when_the_fixture_artifact_is_missing(tmp_path: Path) -> None:
    target = tmp_path / "target"
    target.mkdir()
    for package in _dist.PLUGINS:
        name = _dist.plugin_filename(package)
        (target / name).write_bytes(b"\x7fELF" + name.encode())

    with pytest.raises(_repo.TaskError) as exc:
        _dist._copy_plugins(target, tmp_path / "dist")
    assert _dist.plugin_filename("ovstorage-plugin-test-abi") in str(exc.value)


@pytest.mark.parametrize("release", [False, True], ids=["debug", "release"])
def test_assemble_keeps_the_test_fixture_out_of_plugins(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, release: bool
) -> None:
    target = tmp_path / "target" / ("release" if release else "debug")
    target.mkdir(parents=True)
    for binary in _dist.BINARIES:
        (target / _repo.exe_filename(binary)).write_bytes(b"stub executable")
    for package in _dist.PLUGINS + _dist.TEST_PLUGINS:
        name = _dist.plugin_filename(package)
        (target / name).write_bytes(b"\x7fELF" + name.encode())

    for helper in (
        "_copy_config_templates",
        "_copy_public_docs",
        "_copy_shipped_skills",
        "_copy_dir_recursive",
        "_copy_root_dist_files",
    ):
        monkeypatch.setattr(_dist, helper, lambda source, destination: None)
    monkeypatch.setattr(_dist._version, "read_pyproject_version", lambda root: "9.9.9")
    dist = tmp_path / "dist"

    _dist._assemble(tmp_path, dist, release=release, wheel=False)

    for directory, packages in (
        (_dist.PLUGINS_DIR, _dist.PLUGINS),
        (_dist.TEST_PLUGINS_DIR, _dist.TEST_PLUGINS),
    ):
        assert {path.name for path in (dist / directory).iterdir()} == {
            _dist.plugin_filename(package) for package in packages
        }
        for package in packages:
            name = _dist.plugin_filename(package)
            assert (dist / directory / name).read_bytes() == b"\x7fELF" + name.encode()


def test_wheel_plugin_filenames_match_the_archive_plugins_dir() -> None:
    assert _dist.wheel_plugin_filenames() == tuple(
        _dist.plugin_filename(package) for package in _dist.PLUGINS
    )


# --- the staged archive's declared layout ----------------------------------


def _source_tree(tmp_path: Path, release: bool) -> Path:
    """A repo root that links the real archive inputs and stubs the build outputs."""
    root = tmp_path / "repo"
    root.mkdir()
    for rel in (
        "docs/public",
        "skills",
        _dist.C_SOURCE_DIR,
        _dist.TEST_VECTORS_DIR,
        *(f"ovstorage-core/examples/{example}" for example in _dist.EXAMPLES),
        *_dist.CONFIG_FILES,
        *_dist.ROOT_DIST_FILES,
    ):
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).symlink_to(REPO / rel)
    target = root / "target" / ("release" if release else "debug")
    target.mkdir(parents=True)
    for binary in _dist.BINARIES:
        (target / _repo.exe_filename(binary)).write_bytes(b"stub executable")
    for package in _dist.PLUGINS + _dist.TEST_PLUGINS:
        (target / _dist.plugin_filename(package)).write_bytes(b"stub plugin")
    return root


def _write_manifest(staging: Path) -> None:
    _release_platforms.write_manifest(
        staging,
        version="9.9.9",
        platform_id="linux-x86_64",
        source_sha="a" * 40,
        source_dirty=False,
    )


@pytest.fixture
def assembled(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    root = _source_tree(tmp_path, release=True)
    monkeypatch.setattr(_dist._version, "read_pyproject_version", lambda root: "9.9.9")
    staging = tmp_path / "dist" / "ovstorage-v9.9.9-linux-x86_64"
    _dist._assemble(root, staging, release=True, wheel=False)
    _write_manifest(staging)
    return staging


# Files that stand for each shipped surface. `_assemble` creates every declared
# directory up front, so the layout check alone passes with an empty `docs/` or
# `skills/`; these show that each copy step put content there.
REQUIRED_FILES = (
    *(_repo.exe_filename(binary) for binary in _dist.BINARIES),
    f"{_dist.PLUGINS_DIR}/{_dist.plugin_filename('ovstorage-plugin-core-abi')}",
    f"{_dist.TEST_PLUGINS_DIR}/{_dist.plugin_filename('ovstorage-plugin-test-abi')}",
    f"{_dist.TEST_VECTORS_DIR}/addresses.json",
    "config/ovstorage-mcp.toml",
    "c-source/include/ovstorage.h",
    "c-source/include/ovstorage_plugin.h",
    "examples/python/README.md",
    "docs/tasks/use-mcp-server.md",
    "skills/ovstorage-user-connect-via-mcp/SKILL.md",
    "skills/LICENSE.txt",
    "skills/NOTICE.txt",
    "LICENSE",
    "THIRD_PARTY_NOTICES.md",
    "README.md",
    "AGENTS.md",
)


def _missing_required(staging: Path) -> list[str]:
    return [rel for rel in REQUIRED_FILES if not (staging / rel).is_file()]


def test_assembled_archive_matches_the_declared_layout(assembled: Path) -> None:
    _dist.verify_staged_layout(assembled)
    assert _missing_required(assembled) == []
    assert not (assembled / "services").exists()
    assert not [
        path
        for path in assembled.rglob("*")
        if path.is_file() and path.name.lower().endswith(_dist.SOURCE_MAP_SUFFIX)
    ]


@pytest.mark.parametrize(
    "helper",
    [
        "_copy_plugins",
        "_copy_config_templates",
        "_copy_public_docs",
        "_copy_shipped_skills",
        "_copy_dir_recursive",
        "_copy_root_dist_files",
    ],
)
def test_required_files_catch_a_skipped_copy_step(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, helper: str
) -> None:
    root = _source_tree(tmp_path, release=True)
    monkeypatch.setattr(_dist._version, "read_pyproject_version", lambda root: "9.9.9")
    monkeypatch.setattr(_dist, helper, lambda *args: None)
    staging = tmp_path / "dist" / "ovstorage-v9.9.9-linux-x86_64"
    _dist._assemble(root, staging, release=True, wheel=False)
    assert _missing_required(staging)


def test_declared_layout_keeps_every_shipped_surface() -> None:
    assert {
        "ovstorage",
        "ovstorage-broker",
        "ovstorage-mcp",
        "ovstorage-rest",
        "plugins/",
        "test-plugins/",
        "test-vectors/",
        "config/",
        "c-source/",
        "examples/",
        "docs/",
        "skills/",
        "LICENSE",
        "THIRD_PARTY_NOTICES.md",
        "README.md",
        "AGENTS.md",
        "VERSION",
        "release-manifest.json",
    } == _dist.archive_entries()


def test_staged_layout_refuses_a_services_directory(assembled: Path) -> None:
    (assembled / "services").mkdir()
    (assembled / "services/README.md").write_text("mirror\n", encoding="utf-8")
    with pytest.raises(_repo.TaskError, match=r"unexpected services/"):
        _dist.verify_staged_layout(assembled)


@pytest.mark.parametrize("name", ["bootstrap.js.map", "theme.css.MAP", ".map"])
def test_staged_layout_refuses_a_source_map_at_any_depth(assembled: Path, name: str) -> None:
    nested = assembled / "docs" / "_static" / "scripts"
    nested.mkdir(parents=True)
    (nested / name).write_text("{}", encoding="utf-8")
    with pytest.raises(
        _repo.TaskError, match=rf"source maps docs/_static/scripts/{re.escape(name)}$"
    ):
        _dist.verify_staged_layout(assembled)


@pytest.mark.parametrize("entry", ["LICENSE", "THIRD_PARTY_NOTICES.md", "release-manifest.json"])
def test_staged_layout_refuses_a_missing_entry(assembled: Path, entry: str) -> None:
    (assembled / entry).unlink()
    with pytest.raises(_repo.TaskError, match=rf"missing {entry}$"):
        _dist.verify_staged_layout(assembled)


def _stub_release_pipeline(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, calls: list[str]
) -> None:
    """Stub every `release_archive` step around the layout check, logging each call."""
    record = {"id": "linux-x86_64", "os": "Linux", "archive_format": "tar.gz"}

    def log(name, result=None):
        def call(*args, **kwargs):
            calls.append(name)
            return result

        return call

    monkeypatch.setattr(_dist, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(_dist._release_platforms, "by_id", lambda platform, root: record)
    monkeypatch.setattr(_dist._release_platforms, "validate_host", log("validate_host"))
    monkeypatch.setattr(
        _dist._release_platforms, "source_identity", log("source_identity", ("a" * 40, False))
    )
    monkeypatch.setattr(_dist, "_build_for_archive", log("build"))
    monkeypatch.setattr(_dist._version, "read_pyproject_version", lambda root: "9.9.9")
    monkeypatch.setattr(_dist, "_assemble", log("assemble"))
    monkeypatch.setattr(_dist, "_build_wheel", log("wheel"))
    monkeypatch.setattr(_dist, "_resolve_single_wheel", log("resolve_wheel", tmp_path / "x.whl"))
    monkeypatch.setattr(_dist._release_platforms, "verify_staging", log("verify_staging"))
    monkeypatch.setattr(_dist._release_platforms, "verify_wheel", log("verify_wheel"))
    monkeypatch.setattr(_dist._release_platforms, "write_manifest", log("write_manifest"))
    monkeypatch.setattr(_dist, "_summarize", log("summarize"))
    monkeypatch.setattr(_dist, "run", log("tar"))
    monkeypatch.setattr(_dist._release_platforms, "verify_archive", log("verify_archive"))


def test_release_archive_checks_the_layout_between_manifest_and_tar(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[str] = []
    _stub_release_pipeline(tmp_path, monkeypatch, calls)
    monkeypatch.setattr(
        _dist, "verify_staged_layout", lambda staging: calls.append("verify_staged_layout")
    )

    _dist.release_archive(True, "linux-x86_64")

    order = [c for c in calls if c in {"write_manifest", "verify_staged_layout", "tar", "verify_archive"}]
    assert order == ["write_manifest", "verify_staged_layout", "tar", "verify_archive"]


@pytest.mark.parametrize(
    ("stray", "message"),
    [("services/README.md", "unexpected services/"), ("docs/app.js.map", "source maps docs/app.js.map")],
)
def test_release_archive_never_packs_a_staging_tree_that_fails_the_layout(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, stray: str, message: str
) -> None:
    calls: list[str] = []
    _stub_release_pipeline(tmp_path, monkeypatch, calls)

    def assemble(root: Path, staging: Path, release: bool, wheel: bool) -> None:
        calls.append("assemble")
        for entry in _dist.archive_entries(_repo.exe_filename):
            if entry.endswith("/"):
                (staging / entry).mkdir(parents=True)
            else:
                staging.mkdir(parents=True, exist_ok=True)
                (staging / entry).write_text("stub\n", encoding="utf-8")
        (staging / stray).parent.mkdir(parents=True, exist_ok=True)
        (staging / stray).write_text("stray\n", encoding="utf-8")

    monkeypatch.setattr(_dist, "_assemble", assemble)

    with pytest.raises(_repo.TaskError, match=re.escape(message)):
        _dist.release_archive(True, "linux-x86_64")
    assert "write_manifest" in calls
    assert "tar" not in calls and "verify_archive" not in calls
