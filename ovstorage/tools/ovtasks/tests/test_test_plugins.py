# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise test-plugin staging and CMake build-tree reuse."""

import shutil
import sys

import pytest

import _test_plugins as plugins


@pytest.mark.skipif(
    sys.platform == "win32"
    or shutil.which("cmake") is None
    or shutil.which("cc") is None,
    reason="requires Unix, CMake and a C compiler",
)
@pytest.mark.parametrize("relocate", [False, True])
def test_cpp_driver_cache_reuse_after_checkout_move(tmp_path, monkeypatch, relocate):
    # A small real CMake module exercises the staging/cache lifecycle without
    # compiling the storage runtime or requiring a C++20 compiler.
    root = tmp_path / "checkout"
    source = root / plugins.CPP_DRIVER_DIR
    source.mkdir(parents=True)
    (source / "driver.c").write_text("int driver(void) { return 0; }\n")
    (source / "CMakeLists.txt").write_text(
        "cmake_minimum_required(VERSION 3.16)\n"
        "project(staging_fixture LANGUAGES C)\n"
        "add_library(ovsx_cloud_cpp_driver MODULE driver.c)\n"
        "set_target_properties(ovsx_cloud_cpp_driver PROPERTIES\n"
        '  LIBRARY_OUTPUT_DIRECTORY "${OVSTORAGE_DRIVER_OUTPUT_DIR}")\n'
        "if(APPLE)\n"
        '  set_target_properties(ovsx_cloud_cpp_driver PROPERTIES SUFFIX ".dylib")\n'
        "endif()\n"
    )
    monkeypatch.setenv(plugins.REQUIRE_TEST_PLUGINS_ENV, "1")
    staging = root / plugins.STAGING_SUBDIR
    staging.mkdir(parents=True)
    plugins._stage_cpp_driver(root, staging)
    marker = root / plugins.CPP_DRIVER_BUILD_SUBDIR / "reuse-marker"
    marker.touch()

    if relocate:
        moved = tmp_path / "moved-checkout"
        root.rename(moved)
        root = moved
    # The staging task recreates this directory on every invocation.
    staging = root / plugins.STAGING_SUBDIR
    shutil.rmtree(staging)
    staging.mkdir()
    plugins._stage_cpp_driver(root, staging)

    assert plugins.staged_cpp_driver_so(root).is_file()
    assert (root / plugins.CPP_DRIVER_BUILD_SUBDIR / "reuse-marker").exists() == (
        not relocate
    )


@pytest.mark.parametrize("platform", ["linux", "darwin", "win32"])
def test_remote_fixture_directories_reuse_built_plugins(tmp_path, monkeypatch, platform):
    monkeypatch.setattr(sys, "platform", platform)
    monkeypatch.setattr(plugins, "repo_root", lambda: tmp_path)
    for helper in (
        "_stage_c_driver",
        "_stage_c_source_fixture",
        "_stage_cpp_driver",
        "_stage_root_info_peer",
    ):
        monkeypatch.setattr(plugins, helper, lambda *_: None)
    commands = []

    def run(args, **kwargs):
        commands.append(args)

    monkeypatch.setattr(plugins, "run", run)
    profile = tmp_path / "target/debug"
    profile.mkdir(parents=True)
    for stem in plugins.BUILT_PLUGIN_STEMS:
        (profile / plugins.dll_filename(stem)).write_text(stem, encoding="utf-8")

    for _ in range(2):
        plugins.stage()
        staging = tmp_path / plugins.STAGING_SUBDIR
        for host, stems in plugins.REMOTE_FIXTURE_STEMS.items():
            fixture = staging / host
            assert sorted(path.name for path in fixture.iterdir()) == sorted(
                plugins.dll_filename(stem) for stem in stems
            )
            for stem in stems:
                assert (fixture / plugins.dll_filename(stem)).read_text(encoding="utf-8") == stem
            (fixture / "stale-plugin.so").touch()
    assert len(commands) == 2
    assert all(command[:2] == ["cargo", "build"] for command in commands)
    assert all(command[3::2] == list(plugins.PLUGINS) for command in commands)
