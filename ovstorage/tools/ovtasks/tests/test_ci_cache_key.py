# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the CI cargo cache key's build-definition digest and its lint.

They run against a synthetic tree, so they pin what changes a key and what the
lint rejects rather than the live workflows' current digests.
"""

from pathlib import Path

import pytest

import _ci_cache_key as cck
from _repo import TaskError

_MAKEFILE = """\
OV := $(PYTHON) tools/ovtasks
PYTHON ?= python3
TEST_ENV = RUST_LOG=debug PLUGIN=$(call plugin-path,core)
TEST_PLUGIN_DIR = target/debug
plugin-path = $(TEST_PLUGIN_DIR)/lib$(1).so
UNUSED = 1

build-test-plugins:
\t$(OV)/build_test_plugins.py

test-ci: build-test-plugins
\t$(TEST_ENV) cargo test --workspace

test-recursive:
\t$(MAKE) test-ci

unrelated:
\tcargo build -p something-else
"""

_VERIFY = """\
name: verify
on: [push]
jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    steps:
      # checkout first
      - uses: actions/checkout@v6
      - name: Install Rust toolchain
        uses: ./.github/actions/ensure-rustup
      - name: Cache
        uses: ./.github/actions/cargo-cache
        with:
          save: ${{ github.ref == 'refs/heads/main' }}
          shared-key: test
          definition: verify.yml#test
      - name: Test
        run: make test-ci
  other:
    runs-on: ubuntu-latest
    steps:
      - run: make unrelated
"""

_BORROWER = """\
name: perf
on: [push]
jobs:
  micro:
    runs-on: ubuntu-latest
    steps:
      - uses: ./.github/actions/ensure-rustup
      - uses: ./.github/actions/cargo-cache
        with:
          shared-key: test
          definition: verify.yml#test
      - run: make bench
"""


@pytest.fixture
def tree(tmp_path: Path) -> Path:
    (tmp_path / ".github/workflows").mkdir(parents=True)
    (tmp_path / ".github/workflows/verify.yml").write_text(_VERIFY)
    (tmp_path / ".github/workflows/perf.yml").write_text(_BORROWER)
    for action in ("ensure-rustup", "cargo-cache"):
        (tmp_path / ".github/actions" / action).mkdir(parents=True)
    (tmp_path / ".github/actions/ensure-rustup/action.yml").write_text("runs:\n  using: composite\n  steps:\n    - run: rustup show\n")
    (tmp_path / ".github/actions/cargo-cache/action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n    - uses: Swatinem/rust-cache@abc\n"
    )
    (tmp_path / "Makefile").write_text(_MAKEFILE)
    ovtasks = tmp_path / "tools/ovtasks"
    ovtasks.mkdir(parents=True)
    (ovtasks / "build_test_plugins.py").write_text("import _test_plugins\nfrom _repo import run_task\n")
    (ovtasks / "_test_plugins.py").write_text("PLUGINS = ('a', 'b')\n")
    (ovtasks / "_repo.py").write_text("X = 1\n")
    (ovtasks / "_unrelated.py").write_text("Y = 1\n")
    return tmp_path


def _digest(root: Path, definition: str = "verify.yml#test") -> str:
    return cck.build_definition(root, definition).digest()


def _edit(path: Path, old: str, new: str) -> None:
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new))


def test_definition_reaches_rules_variables_actions_and_imported_scripts(tree: Path) -> None:
    definition = cck.build_definition(tree, "verify.yml#test")
    assert [t for t, _ in definition.make_rules] == ["build-test-plugins", "test-ci"]
    assert [v for v, _ in definition.make_variables] == ["OV", "PYTHON", "TEST_ENV", "TEST_PLUGIN_DIR", "plugin-path"]
    assert [p for p, _ in definition.actions] == [
        ".github/actions/cargo-cache/action.yml",
        ".github/actions/ensure-rustup/action.yml",
    ]
    assert [p for p, _ in definition.scripts] == [
        "tools/ovtasks/_repo.py",
        "tools/ovtasks/_test_plugins.py",
        "tools/ovtasks/build_test_plugins.py",
    ]


@pytest.mark.parametrize(
    "path, old, new",
    [
        (".github/workflows/verify.yml", "run: make test-ci", "run: make test-ci build-test-plugins && true"),
        ("Makefile", "cargo test --workspace", "cargo test --workspace --no-fail-fast"),
        ("Makefile", "TEST_ENV = RUST_LOG=debug", "TEST_ENV = RUST_LOG=trace"),
        # Reached only through `$(call plugin-path,...)`, a hyphenated function.
        ("Makefile", "lib$(1).so", "$(1).so"),
        ("Makefile", "TEST_PLUGIN_DIR = target/debug", "TEST_PLUGIN_DIR = target/release"),
        ("tools/ovtasks/_test_plugins.py", "('a', 'b')", "('a', 'b', 'c')"),
        (".github/actions/ensure-rustup/action.yml", "rustup show", "rustup show active-toolchain"),
    ],
)
def test_a_change_to_what_the_job_builds_changes_the_digest(tree: Path, path: str, old: str, new: str) -> None:
    before = _digest(tree)
    _edit(tree / path, old, new)
    assert _digest(tree) != before


@pytest.mark.parametrize(
    "path, old, new",
    [
        (".github/workflows/verify.yml", "# checkout first", "# check out the tree first"),
        (".github/workflows/verify.yml", "name: Test", "name: Run the tests"),
        (".github/workflows/verify.yml", "timeout-minutes: 30", "timeout-minutes: 45"),
        (".github/workflows/verify.yml", "      - run: make unrelated", "      - run: make unrelated other"),
        ("Makefile", "cargo build -p something-else", "cargo build -p another"),
        ("Makefile", "UNUSED = 1", "UNUSED = 2"),
        ("tools/ovtasks/_unrelated.py", "Y = 1", "Y = 2"),
    ],
)
def test_a_change_outside_the_build_keeps_the_digest(tree: Path, path: str, old: str, new: str) -> None:
    before = _digest(tree)
    _edit(tree / path, old, new)
    assert _digest(tree) == before


def test_a_comment_or_blank_line_inside_a_recipe_keeps_the_rest_of_the_recipe(tree: Path) -> None:
    _edit(tree / "Makefile", "\t$(TEST_ENV) cargo test --workspace\n", "# the workspace tests\n\n\t$(TEST_ENV) cargo test --workspace\n")
    before = _digest(tree)
    _edit(tree / "Makefile", "cargo test --workspace\n", "cargo test --workspace --all-features\n")
    assert _digest(tree) != before


def test_a_job_header_with_a_trailing_comment_is_a_job(tree: Path) -> None:
    _edit(tree / ".github/workflows/verify.yml", "jobs:\n  test:\n", "jobs: # all of them\n  test: # the tests\n")
    assert cck.build_definition(tree, "verify.yml#test").make_rules
    cck.validate(tree)


def test_recursive_make_is_followed(tree: Path) -> None:
    _edit(tree / ".github/workflows/verify.yml", "run: make test-ci", "run: make test-recursive")
    targets = [t for t, _ in cck.build_definition(tree, "verify.yml#test").make_rules]
    assert targets == ["build-test-plugins", "test-ci", "test-recursive"]


@pytest.mark.parametrize("definition", ["verify.yml", "verify.yml#", "#test", ".github/workflows/verify.yml#test"])
def test_a_malformed_definition_is_rejected(tree: Path, definition: str) -> None:
    with pytest.raises(TaskError, match="is not"):
        cck.build_definition(tree, definition)


def test_an_unknown_job_is_rejected(tree: Path) -> None:
    with pytest.raises(TaskError, match="has no job `nope`"):
        cck.build_definition(tree, "verify.yml#nope")


def test_the_lint_accepts_the_synthetic_tree(tree: Path) -> None:
    cck.validate(tree)


def test_the_lint_rejects_a_direct_rust_cache_step(tree: Path) -> None:
    _edit(tree / ".github/workflows/perf.yml", "uses: ./.github/actions/cargo-cache", "uses: Swatinem/rust-cache@abc")
    with pytest.raises(TaskError, match="perf.yml:8 uses Swatinem/rust-cache directly"):
        cck.validate(tree)


def test_the_lint_rejects_a_cache_step_before_ensure_rustup(tree: Path) -> None:
    _edit(tree / ".github/workflows/perf.yml", "      - uses: ./.github/actions/ensure-rustup\n", "")
    with pytest.raises(TaskError, match=r"perf.yml#micro \(step 1\): no ./.github/actions/ensure-rustup"):
        cck.validate(tree)


def test_the_lint_rejects_a_cache_step_before_ensure_rustup_in_the_same_job(tree: Path) -> None:
    path = tree / ".github/workflows/perf.yml"
    text = path.read_text()
    rustup = "      - uses: ./.github/actions/ensure-rustup\n"
    path.write_text(text.replace(rustup, "").replace("      - run: make bench\n", rustup + "      - run: make bench\n"))
    with pytest.raises(TaskError, match=r"perf.yml#micro \(step 1\): no ./.github/actions/ensure-rustup"):
        cck.validate(tree)


@pytest.mark.parametrize(
    "old, new",
    [
        # The donor stops saving.
        ("          save: ${{ github.ref == 'refs/heads/main' }}\n", ""),
        ("          save: ${{ github.ref == 'refs/heads/main' }}\n", "          save: false\n"),
    ],
)
def test_the_lint_rejects_a_key_nothing_saves(tree: Path, old: str, new: str) -> None:
    _edit(tree / ".github/workflows/verify.yml", old, new)
    with pytest.raises(TaskError, match="verify.yml#test does not save the shared key `test`"):
        cck.validate(tree)


def test_the_lint_checks_a_templated_key(tree: Path) -> None:
    _edit(tree / ".github/workflows/verify.yml", "shared-key: test\n", "shared-key: dist-${{ matrix.name }}\n")
    _edit(tree / ".github/workflows/perf.yml", "shared-key: test\n", "shared-key: dist-${{ matrix.name }}\n")
    cck.validate(tree)
    _edit(tree / ".github/workflows/perf.yml", "shared-key: dist-${{ matrix.name }}\n", "shared-key: dist-${{ matrix.os }}\n")
    with pytest.raises(TaskError, match=r"does not save the shared key `dist-\$\{\{ matrix.os \}\}`"):
        cck.validate(tree)


def test_the_lint_rejects_a_definition_that_saves_another_key(tree: Path) -> None:
    _edit(tree / ".github/workflows/perf.yml", "shared-key: test", "shared-key: integration")
    with pytest.raises(TaskError, match="does not save the shared key `integration`"):
        cck.validate(tree)


def test_the_lint_rejects_an_unknown_definition(tree: Path) -> None:
    _edit(tree / ".github/workflows/perf.yml", "definition: verify.yml#test", "definition: verify.yml#tests")
    with pytest.raises(TaskError, match="names no job"):
        cck.validate(tree)


def test_the_lint_rejects_one_key_under_two_definitions(tree: Path) -> None:
    text = (tree / ".github/workflows/verify.yml").read_text()
    (tree / ".github/workflows/verify.yml").write_text(
        text.replace(
            "      - run: make unrelated\n",
            "      - uses: ./.github/actions/ensure-rustup\n"
            "      - uses: ./.github/actions/cargo-cache\n"
            "        with:\n"
            "          shared-key: test\n"
            "          definition: verify.yml#other\n"
            "      - run: make unrelated\n",
        )
    )
    with pytest.raises(TaskError, match="restored under different build definitions"):
        cck.validate(tree)


@pytest.mark.parametrize("donor_runner", ["[self-hosted, omni-vm-linux-x64-cpu]", "\n      - self-hosted\n      - omni-vm-linux-x64-cpu"])
def test_the_lint_rejects_a_borrower_on_another_runner_class(tree: Path, donor_runner: str) -> None:
    # perf run 42424676284: `micro` on a hosted runner found no cache under the
    # exact key the self-hosted `test` job had saved and restored.
    verify = tree / ".github/workflows/verify.yml"
    _edit(verify, "  test:\n    runs-on: ubuntu-latest\n", f"  test:\n    runs-on: {donor_runner}\n")
    expected = r"perf.yml#micro \(step 2\): runs on `ubuntu-latest` but restores the entry verify.yml#test saves on `self-hosted, omni-vm-linux-x64-cpu`"
    with pytest.raises(TaskError, match=expected):
        cck.validate(tree)
    # The same runner selection in the other list form is the same class.
    perf = tree / ".github/workflows/perf.yml"
    _edit(perf, "    runs-on: ubuntu-latest\n", "    runs-on:\n      - 'self-hosted'\n      - omni-vm-linux-x64-cpu\n")
    cck.validate(tree)


def test_the_lint_accepts_a_job_that_saves_its_own_entry_on_another_runner_class(tree: Path) -> None:
    _edit(tree / ".github/workflows/verify.yml", "  test:\n    runs-on: ubuntu-latest\n", "  test:\n    runs-on: [self-hosted, vm]\n")
    _edit(
        tree / ".github/workflows/perf.yml",
        "          shared-key: test\n          definition: verify.yml#test\n",
        "          save: ${{ github.ref == 'refs/heads/main' }}\n          shared-key: micro\n          definition: perf.yml#micro\n",
    )
    cck.validate(tree)


def test_the_lint_checks_the_runner_of_each_job_using_an_action_that_restores(tree: Path) -> None:
    wrapper = tree / ".github/actions/wrapped-cache"
    wrapper.mkdir()
    (wrapper / "action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n"
        "    - uses: ./.github/actions/ensure-rustup\n"
        "    - uses: ./.github/actions/cargo-cache\n"
        "      with:\n        shared-key: test\n        definition: verify.yml#test\n"
    )
    _edit(tree / ".github/workflows/perf.yml", "      - uses: ./.github/actions/ensure-rustup\n", "")
    _edit(
        tree / ".github/workflows/perf.yml",
        "      - uses: ./.github/actions/cargo-cache\n        with:\n          shared-key: test\n          definition: verify.yml#test\n",
        "      - uses: ./.github/actions/wrapped-cache\n",
    )
    cck.validate(tree)
    _edit(tree / ".github/workflows/perf.yml", "    runs-on: ubuntu-latest\n", "    runs-on: macos-15\n")
    with pytest.raises(TaskError, match=r"wrapped-cache/action.yml \(step 2\) \(used by perf.yml#micro\): runs on `macos-15`"):
        cck.validate(tree)


def test_the_lint_compares_a_matrix_runner_with_its_matrix(tree: Path) -> None:
    matrix = "    strategy:\n      matrix:\n        include:\n          - runner: '[\"self-hosted\", \"vm\"]'\n"
    for name in ("verify.yml", "perf.yml"):
        old = "  test:\n    runs-on: ubuntu-latest\n" if name == "verify.yml" else "  micro:\n    runs-on: ubuntu-latest\n"
        _edit(tree / ".github/workflows" / name, old, old.replace("ubuntu-latest", "${{ fromJSON(matrix.runner) }}") + matrix)
    cck.validate(tree)
    # The same expression over a matrix whose rows name another runner.
    _edit(tree / ".github/workflows/perf.yml", '\"vm\"', '\"other-vm\"')
    with pytest.raises(TaskError, match=r"perf.yml#micro \(step 2\): runs on `\$\{\{ fromJSON\(matrix.runner\) \}\} with strategy"):
        cck.validate(tree)


def test_the_lint_follows_a_wrapping_action(tree: Path) -> None:
    wrapper = tree / ".github/actions/macos-toolchain"
    wrapper.mkdir()
    (wrapper / "action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n"
        "    - uses: ./.github/actions/ensure-rustup\n"
        "    - uses: ./.github/actions/cargo-cache\n"
        "      with:\n        shared-key: macos\n        definition: verify.yml#mac\n"
        "        save: ${{ inputs.save-cache }}\n"
    )
    text = (tree / ".github/workflows/verify.yml").read_text()
    (tree / ".github/workflows/verify.yml").write_text(
        text + "  mac:\n    runs-on: macos-15\n    steps:\n      - uses: ./.github/actions/macos-toolchain\n"
        "        with:\n          save-cache: ${{ github.ref == 'refs/heads/main' }}\n"
    )
    cck.validate(tree)
    # The job stops forwarding a save: nothing saves `macos`.
    _edit(tree / ".github/workflows/verify.yml", "          save-cache: ${{ github.ref == 'refs/heads/main' }}\n", "          save-cache: false\n")
    with pytest.raises(TaskError, match="does not save the shared key `macos`"):
        cck.validate(tree)
    _edit(tree / ".github/workflows/verify.yml", "          save-cache: false\n", "          save-cache: ${{ github.ref == 'refs/heads/main' }}\n")
    _edit(wrapper / "action.yml", "    - uses: ./.github/actions/ensure-rustup\n", "")
    with pytest.raises(TaskError, match="macos-toolchain/action.yml"):
        cck.validate(tree)


def test_the_live_tree_passes() -> None:
    cck.validate(Path(__file__).resolve().parents[3])
