# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Exercise the real host build scripts and Cargo feature activation with tiny cdylibs."""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import tomlkit

import _test_plugins
from _repo import dll_filename, repo_root


def _cargo_runner(tmp_path: Path, target: Path, package: str):
    cargo = shutil.which("cargo")
    if cargo is None or shutil.which("rustc") is None:
        pytest.skip("requires Cargo and a Rust toolchain")

    env = {
        key: value for key, value in os.environ.items()
        if not key.startswith("OVSTORAGE_") and key not in {
            "DOCS_RS", "CARGO_TARGET_DIR", "CARGO_BUILD_TARGET", "RUSTC_WRAPPER",
            "CARGO_FEATURE_TEST_FIXTURES",
        }
    }
    env["CARGO_TARGET_DIR"] = str(target)

    def run(*args: str, extra_env: dict[str, str] | None = None) -> str:
        result = subprocess.run(
            [cargo, *args, "--offline", "-p", package],
            cwd=tmp_path,
            env={**env, **(extra_env or {})},
            text=True,
            capture_output=True,
            check=False,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return result.stdout + result.stderr

    return run


def _write_plugin(directory: Path, package: str, stem: str) -> None:
    (directory / "src").mkdir(parents=True)
    (directory / "Cargo.toml").write_text(
        tomlkit.dumps({
            "package": {"name": package, "version": "0.0.0", "edition": "2024"},
            "lib": {"name": stem, "crate-type": ["cdylib"]},
        }),
        encoding="utf-8",
    )
    (directory / "src/lib.rs").touch()


@pytest.mark.parametrize("host", ["broker", "rest"])
def test_only_test_builds_stage_fixtures(tmp_path: Path, host: str) -> None:
    package = f"ovstorage-{host}"
    relative = Path("ovstorage-remote") / package
    source = repo_root() / relative
    manifest = tomlkit.parse((source / "Cargo.toml").read_text(encoding="utf-8"))
    crate = tmp_path / relative
    (crate / "src").mkdir(parents=True)
    (crate / "tests").mkdir()
    shutil.copy2(source / "build.rs", crate / "build.rs")
    # Keep the actual feature definitions and self dev-dependency, without the runtime graph.
    (crate / "Cargo.toml").write_text(
        tomlkit.dumps({
            "package": {
                "name": package,
                "version": {"workspace": True},
                "edition": manifest["package"]["edition"],
                "build": manifest["package"]["build"],
            },
            "features": manifest["features"],
            "dev-dependencies": {package: manifest["dev-dependencies"][package]},
        }),
        encoding="utf-8",
    )

    stems = _test_plugins.REMOTE_FIXTURE_STEMS[host]
    expected = sorted(dll_filename(stem) for stem in stems)
    test_source = f'''\
#[test]
fn fixtures_are_available() {{
    let dir = std::path::Path::new(env!("OVSTORAGE_{host.upper()}_TEST_PLUGIN_DIR"));
    let mut names: Vec<_> = std::fs::read_dir(dir).unwrap()
        .map(|entry| entry.unwrap().file_name().into_string().unwrap()).collect();
    names.sort();
    assert_eq!(names, {json.dumps(expected)});
}}
'''
    (crate / "src/lib.rs").write_text(
        "#[cfg(test)]\nmod tests {\n" + test_source + "}\n", encoding="utf-8"
    )
    (crate / "src/main.rs").write_text(
        "fn main() {}\n#[cfg(test)]\nmod tests {\n" + test_source + "}\n",
        encoding="utf-8",
    )
    (crate / "tests/fixtures.rs").write_text(test_source, encoding="utf-8")

    members = [relative.as_posix()]
    abi_packages = {stem: name for name, stem in _test_plugins.ABI_PACKAGE_STEMS.items()}
    for stem in stems:
        plugin = abi_packages.get(stem, stem.replace("_", "-"))
        group = "ovstorage-remote" if plugin == "ovstorage-plugin-broker" else "ovstorage-core"
        directory = Path(group) / plugin
        members.append(directory.as_posix())
        _write_plugin(tmp_path / directory, plugin, stem)
    workspace = tomlkit.parse((repo_root() / "Cargo.toml").read_text(encoding="utf-8"))
    (tmp_path / "Cargo.toml").write_text(
        tomlkit.dumps({
            "workspace": {
                "members": members,
                "resolver": "3",
                "package": {"version": workspace["workspace"]["package"]["version"]},
            },
        }),
        encoding="utf-8",
    )

    # A custom target directory also exercises nested-target discovery via CACHEDIR.TAG.
    target = tmp_path / "custom-target"
    run = _cargo_runner(tmp_path, target, package)

    def assert_unstaged() -> None:
        assert not (target / "plugin-build").exists()
        assert not list(target.rglob("test-plugins"))
        assert not (tmp_path / "target").exists()

    run("build")
    run("build", "--release")
    assert_unstaged()

    run("test", "--no-run", "--all-features", extra_env={"DOCS_RS": "1"})
    assert_unstaged()

    override = tmp_path / "prebuilt"
    override.mkdir()
    for name in expected:
        (override / name).touch()
    output = run("test", extra_env={
        f"OVSTORAGE_{host.upper()}_TEST_PLUGIN_DIR_OVERRIDE": str(override),
    })
    assert output.count("test fixtures_are_available ... ok") == 1
    assert output.count("test tests::fixtures_are_available ... ok") == 2
    assert_unstaged()

    output = run("test")
    assert output.count("test fixtures_are_available ... ok") == 1
    assert output.count("test tests::fixtures_are_available ... ok") == 2
    # Cargo names a build script's directory `<package>-<hash>` through 1.96
    # and nests it as `<package>/<hash>` in later releases. This workspace has
    # no toolchain file, so the cargo on PATH decides which one is used.
    build = target / "debug/build"
    fixtures = [
        *build.glob(f"{package}-*/out/test-plugins"),
        *build.glob(f"{package}/*/out/test-plugins"),
    ]
    assert len(fixtures) == 1
    assert sorted(path.name for path in fixtures[0].iterdir()) == expected
    # All plugin packages share a single compilation of their dependencies.
    assert len(list((target / "plugin-build").glob("*/debug"))) == 1
    assert not (tmp_path / "target").exists()


def test_example_plugin_builds_only_for_core_tests(tmp_path: Path) -> None:
    core = Path("ovstorage-core/ovstorage")
    example = Path("ovstorage-core/examples/plugin-rust")
    target = tmp_path / "custom-target"
    run = _cargo_runner(tmp_path, target, "ovstorage")
    workspace = tomlkit.parse((repo_root() / "Cargo.toml").read_text(encoding="utf-8"))["workspace"]
    manifest = tomlkit.parse((repo_root() / core / "Cargo.toml").read_text(encoding="utf-8"))
    (tmp_path / "Cargo.toml").write_text(
        tomlkit.dumps({
            "workspace": {
                "members": [core.as_posix(), example.as_posix()],
                "resolver": workspace["resolver"],
                "package": {"version": workspace["package"]["version"]},
                "dependencies": {"ovstorage": workspace["dependencies"]["ovstorage"]},
            },
        }),
        encoding="utf-8",
    )
    crate = tmp_path / core
    (crate / "src").mkdir(parents=True)
    shutil.copy2(repo_root() / core / "build.rs", crate / "build.rs")
    # Let Cargo resolve the real default features, including indirect activation
    # of test-fixtures. Omit only edges to dependencies outside this workspace.
    features = manifest["features"]
    (crate / "Cargo.toml").write_text(
        tomlkit.dumps({
            "package": manifest["package"],
            "features": {
                name: [entry for entry in entries if entry in features]
                for name, entries in features.items()
            },
            "dev-dependencies": {"ovstorage": manifest["dev-dependencies"]["ovstorage"]},
        }),
        encoding="utf-8",
    )
    (crate / "src/lib.rs").write_text(
        '#[test] fn example_is_available() {\n'
        '    assert!(std::path::Path::new(env!("OVSTORAGE_EXAMPLE_PLUGIN_RUST_SO")).is_file());\n'
        '}\n',
        encoding="utf-8",
    )
    _write_plugin(tmp_path / example, _test_plugins.EXAMPLE_PLUGIN_PACKAGE, _test_plugins.EXAMPLE_PLUGIN_STEM)

    run("build")
    assert not (target / "plugin-build").exists()
    # A nested Cargo invocation can inherit the outer host's feature flag.
    run("build", "--release", extra_env={"CARGO_FEATURE_TEST_FIXTURES": "1"})
    assert not (target / "plugin-build").exists()
    assert "test example_is_available ... ok" in run("test")
    plugin_dir = target / "plugin-build/example-rust/debug"
    assert (plugin_dir / dll_filename(_test_plugins.EXAMPLE_PLUGIN_STEM)).is_file()
