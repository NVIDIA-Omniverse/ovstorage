# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the ThreadSanitizer plugin build's configuration."""

import re
from pathlib import Path

import _test_plugins
import _tsan_plugins
import pytest
from _repo import TaskError, repo_root


def test_toolchain_is_a_dated_nightly() -> None:
    # A floating `nightly` would move the instrumentation, the runtime and
    # std's source under the job without a commit.
    assert re.fullmatch(r"nightly-\d{4}-\d{2}-\d{2}", _tsan_plugins.TOOLCHAIN)


def test_plugin_stems_agree_with_the_test_plugin_staging() -> None:
    stems = {**_test_plugins.ABI_PACKAGE_STEMS, "ovstorage-plugin-azure": "ovstorage_plugin_azure"}
    for package, stem in _tsan_plugins.PLUGIN_PACKAGES.items():
        assert stems[package] == stem
        assert stem in _test_plugins.STAGED_V2_STEMS


def test_cargo_env_instruments_target_artifacts(monkeypatch) -> None:
    monkeypatch.setenv("RUSTFLAGS", "-D warnings")
    monkeypatch.setenv("CARGO_ENCODED_RUSTFLAGS", "-Cdebuginfo=1")
    env = _tsan_plugins.cargo_env("x86_64-unknown-linux-gnu")
    assert env["RUSTFLAGS"] == "-Zsanitizer=thread"
    assert env["CARGO_ENCODED_RUSTFLAGS"] == "-Zsanitizer=thread"
    # Per-target spellings leave plain CFLAGS untouched. Host-side C built
    # through cc also gets these flags when host and target triples match.
    assert env["CFLAGS_x86_64_unknown_linux_gnu"] == "-fsanitize=thread"
    assert "CFLAGS" not in env
    root = Path("/repo")
    args = _tsan_plugins.cargo_args("build", "x86_64-unknown-linux-gnu", root)
    assert args[:3] == ["cargo", f"+{_tsan_plugins.TOOLCHAIN}", "build"]
    assert "-Zbuild-std" in args
    assert args[args.index("--target") + 1] == "x86_64-unknown-linux-gnu"
    # Compared as a Path: the argument is spelled with the host's separator.
    assert Path(args[args.index("--target-dir") + 1]) == root / _tsan_plugins.TARGET_SUBDIR


def test_rust_tests_include_library_units_and_integration_tests(monkeypatch) -> None:
    calls = []
    monkeypatch.setattr(_tsan_plugins, "rust_target", lambda: "x86_64-unknown-linux-gnu")
    monkeypatch.setattr(_tsan_plugins, "run", lambda args, **kwargs: calls.append(args))
    _tsan_plugins.test_rust()
    assert len(calls) == 1
    args = calls[0]
    assert "--lib" in args
    assert "--tests" in args
    assert "--doc" not in args
    for package in _tsan_plugins.TEST_PACKAGES:
        assert ["-p", package] == args[args.index(package) - 1 : args.index(package) + 1]


def test_tsan_options_always_carry_the_suppressions(monkeypatch) -> None:
    root = Path("/repo")
    monkeypatch.delenv("TSAN_OPTIONS", raising=False)
    options = _tsan_plugins.tsan_options(root)
    assert f"suppressions='{root / _tsan_plugins.SUPPRESSIONS_SOURCE}'" in options
    monkeypatch.setenv("TSAN_OPTIONS", "verbosity=1")
    # The caller's flags come last, where the runtime lets them override.
    assert _tsan_plugins.tsan_options(root).endswith(" verbosity=1")
    assert "suppressions=" in _tsan_plugins.tsan_options(root)


def test_tsan_options_quotes_suppressions_path_with_spaces(monkeypatch) -> None:
    monkeypatch.delenv("TSAN_OPTIONS", raising=False)
    root = Path("/checkout with spaces")
    assert (
        f"suppressions='{root / _tsan_plugins.SUPPRESSIONS_SOURCE}'"
        in _tsan_plugins.tsan_options(root)
    )


def _guard_stub(monkeypatch, list_output: str, component_output: str):
    """Wire `_require_toolchain`'s probes to fixed output and record every
    rustup command it runs, so a test can assert it never auto-installs."""
    calls: list[list[str]] = []
    monkeypatch.setattr(_tsan_plugins.shutil, "which", lambda _cmd: "/usr/bin/rustup")

    def fake_capture(args, **kwargs):
        calls.append(args)
        if args[:2] == ["rustup", "toolchain"]:
            return list_output
        if args[:2] == ["rustup", "component"]:
            return component_output
        raise AssertionError(f"unexpected probe: {args}")

    monkeypatch.setattr(_tsan_plugins, "capture", fake_capture)
    return calls


def test_require_toolchain_lists_and_never_runs_the_toolchain(monkeypatch) -> None:
    # `rustup run` / `cargo +TOOLCHAIN` auto-install on rustup 1.28+, so the
    # guard must probe only with commands that never install.
    installed = f"stable-x86_64-unknown-linux-gnu (default)\n{_tsan_plugins.TOOLCHAIN}-x86_64-unknown-linux-gnu\n"
    calls = _guard_stub(monkeypatch, installed, "cargo\nrust-src\nrustc\n")
    _tsan_plugins._require_toolchain()
    assert calls, "the guard must probe rustup"
    for args in calls:
        assert args[1] != "run", args
        assert "install" not in args, args


def test_require_toolchain_rejects_a_missing_toolchain(monkeypatch) -> None:
    calls = _guard_stub(monkeypatch, "stable-x86_64-unknown-linux-gnu (default)\n", "rust-src\n")
    with pytest.raises(TaskError, match="run `make tsan-toolchain` first"):
        _tsan_plugins._require_toolchain()
    # It stops at the list probe: no point checking components on an absent toolchain.
    assert all(args[:2] != ["rustup", "component"] for args in calls)


def test_require_toolchain_rejects_a_toolchain_without_rust_src(monkeypatch) -> None:
    # An auto-installed or minimal-profile nightly is present but lacks rust-src.
    installed = f"{_tsan_plugins.TOOLCHAIN}-x86_64-unknown-linux-gnu\n"
    _guard_stub(monkeypatch, installed, "cargo\nrustc\nrust-std-x86_64-unknown-linux-gnu\n")
    with pytest.raises(TaskError, match="rust-src"):
        _tsan_plugins._require_toolchain()


# Frames outside SQLite that a suppression may name, each a happens-before
# edge the TSan runtime does not model; the suppressions file carries the
# reproduction for each.
UNMODELLED_EDGE_SUPPRESSIONS = {
    # Tokio's epoll token hand-off through an fcntl(F_DUPFD_CLOEXEC) duplicate.
    "tokio::runtime::io::registration_set::RegistrationSet>::allocate",
}

SQLITE_SUPPRESSIONS = {
    "sqlite3MutexInit",
    "sqlite3_initialize",
    "unixOpen",
    "unixRandomness",
    # WAL recovery's plain stores against a reader's optimistic read-mark load.
    "walIndexRecover",
}


def test_suppressions_reach_only_sqlite_and_unmodelled_edges() -> None:
    text = (repo_root() / _tsan_plugins.SUPPRESSIONS_SOURCE).read_text(encoding="utf-8")
    entries = [
        line.strip() for line in text.splitlines() if line.strip() and not line.startswith("#")
    ]
    assert entries
    for entry in entries:
        kind, _, function = entry.partition(":")
        assert kind == "race"
        assert function in SQLITE_SUPPRESSIONS | UNMODELLED_EDGE_SUPPRESSIONS, entry
        assert "ovstorage" not in function, entry
