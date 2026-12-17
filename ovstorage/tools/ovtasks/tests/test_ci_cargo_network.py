# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for cargo's CI network policy: the workflow lint, run against a
synthetic tree, and the retry probe's verdict and plumbing."""

import os
import sys
from pathlib import Path

import pytest

import _ci_cargo_network as net
from _repo import TaskError, repo_root

_ENV = """\
env:
  # Cargo's registry transport.
  CARGO_NET_RETRY: "5"
  CARGO_HTTP_MULTIPLEXING: "false"
  CARGO_TERM_COLOR: always

"""

_BUILD = """\
name: build
on: [push]
{env}jobs:
  rust:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      - uses: actions/checkout@v6
      - name: Build
        run: cargo build --workspace
"""

_DOCS = """\
name: docs
on: [push]
jobs:
  lint:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@v6
      - run: python3 tools/ovtasks/lint_docs.py
"""


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/build.yml").write_text(_BUILD.format(env=_ENV))
    (tmp_path / ".github/workflows/docs.yml").write_text(_DOCS)
    (tmp_path / ".github/actions/ensure-rustup").mkdir(parents=True)
    (tmp_path / ".github/actions/ensure-rustup/action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: rustup toolchain install\n"
    )
    (tmp_path / "Makefile").write_text("test-ci:\n\tcargo test --workspace\n\nlint-docs:\n\tpython3 tools/ovtasks/lint_docs.py\n")
    ovtasks = tmp_path / "tools/ovtasks"
    ovtasks.mkdir(parents=True)
    # Names cargo only in prose, which runs nothing.
    (ovtasks / "lint_docs.py").write_text('"""Check the docs, which mention cargo build."""\nimport _docs\nimport json\n')
    (ovtasks / "_docs.py").write_text("PAGES = ('a.md',)\n")
    return tmp_path


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))


def test_the_lint_accepts_the_synthetic_tree(tree: Path) -> None:
    # docs.yml runs no cargo and needs no policy.
    net.validate(tree)


def test_the_lint_rejects_a_cargo_workflow_without_the_policy(tree: Path) -> None:
    (tree / ".github/workflows/build.yml").write_text(_BUILD.format(env=""))
    with pytest.raises(TaskError, match=r"build\.yml: `rust` \(names `cargo`\) runs cargo.*CARGO_NET_RETRY is unset; CARGO_HTTP_MULTIPLEXING is unset"):
        net.validate(tree)


def test_the_lint_rejects_another_value(tree: Path) -> None:
    _edit(tree / ".github/workflows/build.yml", 'CARGO_NET_RETRY: "5"', 'CARGO_NET_RETRY: "2"')
    with pytest.raises(TaskError, match=r"CARGO_NET_RETRY is '2'"):
        net.validate(tree)


@pytest.mark.parametrize(
    "run, extra",
    [
        ("make test-ci", ""),
        ("echo building", "      - uses: ./.github/actions/ensure-rustup\n"),
        ("maturin develop", ""),
    ],
    ids=["through-a-make-rule", "through-a-local-action", "maturin"],
)
def test_the_lint_finds_cargo_beyond_the_job_text(tree: Path, run: str, extra: str) -> None:
    (tree / ".github/workflows/build.yml").write_text(
        _BUILD.format(env="").replace("run: cargo build --workspace", f"run: {run}\n{extra}")
    )
    with pytest.raises(TaskError, match=r"`rust` \((names `(cargo|rustup|maturin)`)\) runs cargo"):
        net.validate(tree)


def _docs_job_runs(tree: Path, run: str) -> None:
    _edit(tree / ".github/workflows/docs.yml", "run: python3 tools/ovtasks/lint_docs.py", f"run: {run}")


@pytest.mark.parametrize(
    "module, source",
    [
        ("lint_docs.py", 'import subprocess\nsubprocess.run(["cargo", "metadata", "--locked"])\n'),
        ("_docs.py", 'def licenses(run):\n    return run(("cargo", "metadata"))\n'),
        ("_docs.py", 'import os\nos.system("cargo fetch")\n'),
    ],
    ids=["in-the-script", "in-an-imported-module", "as-a-shell-string"],
)
def test_the_lint_follows_a_python_script_to_its_cargo_call(tree: Path, module: str, source: str) -> None:
    (tree / "tools/ovtasks" / module).write_text(source)
    with pytest.raises(TaskError, match=r"docs\.yml: `lint` \(runs tools/ovtasks/lint_docs\.py, which runs cargo"):
        net.validate(tree)


def test_the_lint_follows_an_import_from_a_package(tree: Path) -> None:
    (tree / "tools/osrb").mkdir()
    (tree / "tools/osrb/__init__.py").write_text("")
    (tree / "tools/osrb/meta.py").write_text('CMD = ["cargo", "metadata"]\n')
    (tree / "tools/osrb/triage.py").write_text("from tools.osrb import meta\n")
    _docs_job_runs(tree, "python3 tools/osrb/triage.py")
    with pytest.raises(TaskError, match=r"triage\.py, which runs cargo through tools/osrb/meta\.py"):
        net.validate(tree)


def test_the_lint_follows_a_shell_script_and_the_scripts_it_runs(tree: Path) -> None:
    (tree / "tools/fetch.sh").write_text("#!/bin/sh\nset -eu\n./tools/inner.sh\n")
    (tree / "tools/inner.sh").write_text("#!/bin/sh\ncargo fetch --locked\n")
    _docs_job_runs(tree, "bash tools/fetch.sh")
    with pytest.raises(TaskError, match=r"runs tools/fetch\.sh, which runs cargo through tools/inner\.sh"):
        net.validate(tree)


def test_the_lint_follows_pytest_over_a_directory(tree: Path) -> None:
    (tree / "tools/ovtasks/tests").mkdir()
    (tree / "tools/ovtasks/tests/test_build.py").write_text('import subprocess\n\ndef test_it():\n    subprocess.run(["cargo", "build"])\n')
    _docs_job_runs(tree, "python -m pytest -q tools/ovtasks/tests")
    with pytest.raises(TaskError, match=r"runs pytest over tools/ovtasks/tests"):
        net.validate(tree)


@pytest.mark.parametrize(
    "run, write",
    [
        ("python3 tools/ovtasks/generated.py", None),
        ("python3 tools/broken.py", "def (\n"),
    ],
    ids=["no-such-file", "does-not-parse"],
)
def test_a_script_the_lint_cannot_read_counts_as_running_cargo(tree: Path, run: str, write: str | None) -> None:
    if write is not None:
        (tree / run.split()[-1]).write_text(write)
    _docs_job_runs(tree, run)
    with pytest.raises(TaskError, match=r"docs\.yml: `lint`"):
        net.validate(tree)


def test_the_lint_rejects_a_job_level_override(tree: Path) -> None:
    _edit(
        tree / ".github/workflows/build.yml",
        "    timeout-minutes: 30\n",
        "    timeout-minutes: 30\n    env:\n      CARGO_NET_RETRY: \"10\"\n",
    )
    with pytest.raises(TaskError, match=r"build\.yml:\d+ sets cargo's network policy outside"):
        net.validate(tree)


def test_the_lint_rejects_the_policy_in_an_action(tree: Path) -> None:
    _edit(
        tree / ".github/actions/ensure-rustup/action.yml",
        "run: rustup toolchain install\n",
        'run: |\n        rustup toolchain install\n        echo "CARGO_HTTP_MULTIPLEXING=false" >> "$GITHUB_ENV"\n',
    )
    with pytest.raises(TaskError, match=r"ensure-rustup/action\.yml:\d+ sets cargo's network policy in an action"):
        net.validate(tree)


def test_a_comment_naming_the_policy_is_not_a_setting(tree: Path) -> None:
    _edit(tree / ".github/workflows/build.yml", "      - name: Build\n", "      # CARGO_NET_RETRY comes from env.\n      - name: Build\n")
    net.validate(tree)


def test_the_live_tree_passes() -> None:
    root = repo_root()
    if not (root / ".github" / "workflows").is_dir():
        pytest.skip("the public source export carries no workflows")
    net.validate(root)


# --- the probe ----------------------------------------------------------------


def test_a_cargo_that_retried_passes() -> None:
    net.assess(101, "warning: spurious network error (1 try remaining): [7] Could not connect\nerror: failed to get `x`\n")


def test_a_cargo_that_failed_without_retrying_is_rejected() -> None:
    with pytest.raises(TaskError, match=r"without retrying it.*rust-lang/cargo#17131"):
        net.assess(101, "error: failed to get `x`\n  [7] Could not connect to server\n")


def test_a_probe_that_resolved_is_rejected() -> None:
    with pytest.raises(TaskError, match="did not reach it"):
        net.assess(0, "")


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in cargo is a POSIX shell script")
def test_the_probe_runs_the_pinned_cargo_against_a_refusing_registry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The stand-in records what the probe gives cargo and answers as a cargo
    # that retries does.
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    record = tmp_path / "record"
    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo "cargo 0.0.0 (stand-in)"; exit 0; fi\n'
        f'{{ echo "toolchain=$RUSTUP_TOOLCHAIN retry=$CARGO_NET_RETRY"; cat "$CARGO_HOME/config.toml"; }} > "{record}"\n'
        'echo "warning: spurious network error (1 try remaining): [7] Could not connect to server" >&2\n'
        "exit 101\n"
    )
    cargo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    (tmp_path / "rust-toolchain.toml").write_text('[toolchain]\nchannel = "9.9.9"\n')
    assert net.probe(tmp_path) == "cargo 0.0.0 (stand-in)"
    seen = record.read_text()
    assert "toolchain=9.9.9 retry=1" in seen
    assert 'replace-with = "refusing"' in seen and "sparse+http://127.0.0.1:" in seen


@pytest.mark.skipif(sys.platform == "win32", reason="the stand-in cargo is a POSIX shell script")
def test_a_probe_that_hangs_reports_a_timeout_not_a_verdict(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    cargo = bin_dir / "cargo"
    cargo.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--version" ]; then echo "cargo 0.0.0 (stand-in)"; exit 0; fi\n'
        'echo "    Updating crates.io index" >&2\n'
        "exec sleep 30\n"
    )
    cargo.chmod(0o755)
    monkeypatch.setenv("PATH", f"{bin_dir}{os.pathsep}{os.environ['PATH']}")
    monkeypatch.setattr(net, "PROBE_TIMEOUT", 1)
    with pytest.raises(TaskError, match=r"did not finish within 1 s, so the probe has no verdict(?s:.*)Updating crates\.io index"):
        net.probe(tmp_path)


@pytest.mark.parametrize("first", ["tools/a.py", "tools/b.py"], ids=["cycle-member-first", "cycle-entry-first"])
def test_an_import_cycle_does_not_hide_cargo(tmp_path: Path, first: str) -> None:
    # a imports b and then c; b imports a back; c runs cargo. b runs cargo only
    # through a, whichever of the two is scanned first.
    tools = tmp_path / "tools"
    tools.mkdir()
    (tools / "a.py").write_text("import b\nimport c\n")
    (tools / "b.py").write_text("import a\n")
    (tools / "c.py").write_text('CMD = ["cargo", "metadata"]\n')
    scan = net.ScriptScan(tmp_path)
    second = "tools/b.py" if first == "tools/a.py" else "tools/a.py"
    for rel in (first, second):
        assert scan.runs_cargo((tmp_path / rel).resolve()), rel
    assert "through tools/c.py" in scan.names_cargo("python3 tools/b.py")
