# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Tests for the Windows test-selection gate and runner.

The live tree passes, which proves nothing about what the gate rejects. These
drive it against a synthetic Makefile, workflows and crate written into a
temporary tree, with the crate's targets injected in place of `cargo metadata`.
"""

import dataclasses
import json

import pytest

import _windows_test_selection as gate
import test_windows_selection as runner
from _repo import TaskError

_MAKEFILE = """\
lint-windows-test-selection:
\t$(OV)/lint_windows_test_selection.py

test-windows-selection:
\t$(OV)/test_windows_selection.py

test-c-source:
\t$(OV)/host_report.py
\tcargo test -p ovstorage-c-source-cc-test

test-byte-cache-protocol:
\tcargo test -p ovstorage-cache --features test-seams

other:
\ttrue
"""

_WORKFLOW = """\
jobs:
  c-source-linux:
    steps:
      - run: cargo test -p ovstorage --lib
  c-source-windows:
    runs-on: windows-latest
    steps:
      # make test-windows-selection
      - uses: actions/checkout@v6
      - name: Test C source implementation
        env:
          OVSTORAGE_REQUIRE_CPP20: "1"
          # A comment between entries.
          OVSTORAGE_REQUIRE_SANITIZERS: "1"
        run: make test-c-source
      - name: Test the byte cache
        timeout-minutes: 20
        run: make test-byte-cache-protocol
      - name: Test the ovstorage Windows selection
        run: make test-windows-selection
  macos:
    steps:
      - run: make test-windows-selection
"""

_FILE_MOD = """\
fn production() -> bool {
    cfg!(windows)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn gated_by_attribute() {}

    #[tokio::test]
    async fn branches_on_platform() {
        if cfg!(windows) {
            assert!(production());
        }
    }

    #[cfg(all(
        windows,
        feature = "a-feature-name-long-enough-to-make-rustfmt-split-this"
    ))]
    #[test]
    fn gated_by_a_multiline_attribute() {}

    #[test]
    fn branches_on_a_split_cfg_macro() {
        let windows = cfg!(
            windows
        );
        assert!(windows || !windows);
    }

    #[cfg(not(windows))]
    #[test]
    fn posix_only() {}

    #[cfg(all(
        test,
        not(windows)
    ))]
    #[test]
    fn posix_only_multiline() {}

    // Prose about cfg!(windows) is not a Windows branch.
    #[test]
    fn comment_only() {
        let url = "file:///C:/x"; // cfg!(windows) in a trailing comment
        assert!(!url.is_empty());
    }

    #[cfg(windows)] // Uses Windows APIs.
    #[test]
    fn gated_by_an_attribute_with_a_trailing_comment() {}

    #[test]
    fn branches_on_a_compound_cfg_macro() {
        if cfg!(all(test, target_os = "windows")) {
            return;
        }
        if cfg!(any(unix, windows)) {
            return;
        }
    }

    #[test]
    fn returns_early_unless_windows() {
        if cfg!(not(windows)) {
            return;
        }
    }

    #[test]
    fn returns_early_unless_windows_by_statement() {
        #[cfg(not(windows))]
        return;
    }

    #[test]
    fn branches_on_a_nested_not_windows() {
        if cfg!(all(test, not(any(windows, target_os = "windows")))) {
            return;
        }
    }

    #[cfg(feature = "windows")]
    #[test]
    fn gated_by_a_feature_named_windows() {}

    #[test]
    fn portable() {
        assert_eq!(1, 1);
    }
}
"""

_AUTH = """\
#[cfg(test)]
mod tests {
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_session() {}
}
"""

_GATED_MOD = """\
#[cfg(all(test, windows))]
mod windows_tests {
    #[test]
    fn inside_a_gated_module() {}
}
"""



_WIN_TARGET = """\
#[cfg(windows)]
#[test]
fn drive_paths() {}

#[test]
fn portable() {}
"""

_PORTABLE_TARGET = """\
#[test]
fn portable() {}
"""

# A target directory whose root declares a file module carrying the Windows test.
_DIR_MAIN = """\
mod inner;
"""

_DIR_INNER = """\
#[test]
fn branches() {
    if cfg!(windows) {
        return;
    }
}
"""

# A shared helper module, Windows-gated at its declaration.
_GATED_DECL_ROOT = """\
#[cfg(windows)]
mod shared;

#[test]
fn portable() {}
"""

_SHARED = """\
#[test]
fn helper_case() {}
"""

_INNER_GATED = """\
// SPDX-License-Identifier: Apache-2.0
#![cfg(windows)]

#[test]
fn whole_file() {}
"""

_UNIX_ONLY = """\
#![cfg(unix)]

#[test]
fn posix() {}
"""


# A second package: a Windows test in its lib, one in an integration target,
# and a fixture string that only mentions `cfg(windows)`.
_REMOTE_LIB = """\
#[cfg(test)]
mod tests {
    #[test]
    fn named_pipe() {
        if cfg!(windows) {
            return;
        }
    }

    #[test]
    fn fixture_text_is_not_a_predicate() {
        let toml = r#"
[target.'cfg(windows)'.dependencies]
"#;
        let message = "needs cfg!(windows)";
        assert!(!toml.is_empty() && !message.is_empty());
    }
}
"""

_REMOTE_BIN = """\
fn main() {}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    #[test]
    fn service_entry() {}
}
"""

# A package another make target of the job runs in full (`test-byte-cache-protocol`).
_CACHE_LIB = """\
#[cfg(windows)]
#[test]
fn sharing_violation_is_transient() {}
"""


def _tree(tmp_path, monkeypatch, extra_src=None, extra_tests=None, targets=None):
    workflows = tmp_path / ".github" / "workflows"
    workflows.mkdir(parents=True)
    for name in ("verify.yml", "release-candidate.yml"):
        (workflows / name).write_text(_WORKFLOW, encoding="utf-8")
    (tmp_path / "Makefile").write_text(_MAKEFILE, encoding="utf-8")
    crate = tmp_path / "ovstorage-core" / "ovstorage"
    src = crate / "src"
    (src / "file").mkdir(parents=True)
    (src / "auth").mkdir()
    (src / "lib.rs").write_text("mod auth;\nmod file;\nmod temp;\n", encoding="utf-8")
    (src / "auth.rs").write_text("mod capability;\n", encoding="utf-8")
    (src / "file" / "mod.rs").write_text(_FILE_MOD, encoding="utf-8")
    (src / "auth" / "capability.rs").write_text(_AUTH, encoding="utf-8")
    (src / "temp.rs").write_text(_GATED_MOD, encoding="utf-8")
    tests = crate / "tests"
    files = {
        "win.rs": _WIN_TARGET,
        "portable.rs": _PORTABLE_TARGET,
        "watch_topology.rs": _PORTABLE_TARGET,
        "dir/main.rs": _DIR_MAIN,
        "dir/inner.rs": _DIR_INNER,
        "gated_decl.rs": _GATED_DECL_ROOT,
        "shared/mod.rs": _SHARED,
        "inner_gated.rs": _INNER_GATED,
        "unix_only.rs": _UNIX_ONLY,
        **(extra_tests or {}),
    }
    for name, text in files.items():
        (tests / name).parent.mkdir(parents=True, exist_ok=True)
        (tests / name).write_text(text, encoding="utf-8")
    for name, text in (extra_src or {}).items():
        (src / name).write_text(text, encoding="utf-8")
    remote = tmp_path / "ovstorage-remote" / "remote"
    (remote / "src").mkdir(parents=True)
    (remote / "tests").mkdir()
    (remote / "src" / "lib.rs").write_text(_REMOTE_LIB, encoding="utf-8")
    (remote / "src" / "main.rs").write_text(_REMOTE_BIN, encoding="utf-8")
    (remote / "tests" / "pipe.rs").write_text(_WIN_TARGET, encoding="utf-8")
    (remote / "tests" / "remote_portable.rs").write_text(_PORTABLE_TARGET, encoding="utf-8")
    cache = tmp_path / "ovstorage-core" / "ovstorage-cache"
    (cache / "src").mkdir(parents=True)
    (cache / "tests").mkdir()
    (cache / "src" / "lib.rs").write_text(_CACHE_LIB, encoding="utf-8")
    (cache / "tests" / "crash.rs").write_text(_WIN_TARGET, encoding="utf-8")
    if targets is None:
        targets = (
            [_target("ovstorage", crate, "lib", "ovstorage", src / "lib.rs")]
            + [
                _target("ovstorage", crate, "test", name, tests / f"{name}.rs")
                for name in ("win", "portable", "watch_topology", "gated_decl", "inner_gated", "unix_only")
            ]
            + [_target("ovstorage", crate, "test", "dir", tests / "dir" / "main.rs")]
            + [
                _target("remote", remote, "lib", "remote", remote / "src" / "lib.rs"),
                _target("remote", remote, "bin", "remote-service", remote / "src" / "main.rs"),
                _target("remote", remote, "test", "pipe", remote / "tests" / "pipe.rs"),
                _target("remote", remote, "test", "remote_portable", remote / "tests" / "remote_portable.rs"),
                _target("ovstorage-cache", cache, "lib", "ovstorage_cache", cache / "src" / "lib.rs"),
                _target(
                    "ovstorage-cache", cache, "test", "crash", cache / "tests" / "crash.rs", ("test-seams",)
                ),
            ]
        )
    monkeypatch.setattr(gate, "repo_root", lambda: tmp_path)
    monkeypatch.setattr(gate, "workspace_targets", lambda root: targets)
    monkeypatch.setattr(gate, "KNOWN_FAILING", {})
    return tmp_path


def _target(package, package_dir, kind, name, src, features=(), test=True):
    return gate.Target(package, kind, name, src, package_dir, tuple(features), test)


def test_a_recipe_without_target_filters_does_not_run_a_target_cargo_skips_by_default(tmp_path):
    untested = _target("p", tmp_path, gate.LIB, "p", tmp_path / "lib.rs", test=False)
    tested = _target("p", tmp_path, gate.LIB, "p", tmp_path / "lib.rs")
    default = gate._CargoTest(packages={"p"})
    assert default.runs(tested)
    # `test = false` drops the target from cargo's default selection, so it
    # falls to `make test-windows-selection`, which names it.
    assert not default.runs(untested)
    assert gate._CargoTest(packages={"p"}, filters={(gate.LIB, None)}).runs(untested)


@pytest.mark.parametrize(
    ("flag", "kind", "name"),
    [("--tests", "test", "t"), ("--bins", "bin", "b"), ("--all-targets", "test", "t"), ("--all-targets", "lib", "p")],
)
def test_a_whole_kind_flag_does_not_run_a_target_cargo_skips_by_default(tmp_path, flag, kind, name):
    untested = _target("p", tmp_path, kind, name, tmp_path / "x.rs", test=False)
    tested = _target("p", tmp_path, kind, name, tmp_path / "x.rs")
    recipe = gate._cargo_test(f"cargo test -p p {flag}")
    assert recipe.runs(tested)
    assert not recipe.runs(untested)
    # Naming the target runs it whatever its `test` flag.
    named = "--lib" if kind == "lib" else f"--{kind} {name}"
    assert gate._cargo_test(f"cargo test -p p {named}").runs(untested)


def _select(root):
    return gate.select(root, gate.workspace_targets(root))


def _found(chosen, package, kind=None):
    return sorted(
        (t.target.name, t.path)
        for t in chosen.tests
        if t.target.package == package and (kind is None or t.target.kind == kind)
    )


def test_detects_attribute_body_and_module_gated_lib_tests(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    paths = [path for _, path in _found(_select(root), "ovstorage", "lib")]
    assert paths == [
        "auth::capability::tests::windows_session",
        "file::tests::branches_on_a_compound_cfg_macro",
        "file::tests::branches_on_a_nested_not_windows",
        "file::tests::branches_on_a_split_cfg_macro",
        "file::tests::branches_on_platform",
        "file::tests::gated_by_a_multiline_attribute",
        "file::tests::gated_by_an_attribute_with_a_trailing_comment",
        "file::tests::gated_by_attribute",
        "file::tests::returns_early_unless_windows",
        "file::tests::returns_early_unless_windows_by_statement",
        "temp::windows_tests::inside_a_gated_module",
    ]


def test_selects_each_integration_target_that_compiles_a_windows_test(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    chosen = _select(root)
    assert _found(chosen, "ovstorage", "test") == [
        ("dir", "inner::branches"),
        ("gated_decl", "shared::helper_case"),
        ("inner_gated", "whole_file"),
        ("win", "drive_paths"),
    ]
    # `watch_topology` has no Windows-specific test; it is in ALSO_ON_WINDOWS.
    assert [t.label() for t in chosen.targets if t.package == "ovstorage"] == [
        "ovstorage lib",
        "ovstorage test dir",
        "ovstorage test gated_decl",
        "ovstorage test inner_gated",
        "ovstorage test watch_topology",
        "ovstorage test win",
    ]


def test_every_workspace_package_is_scanned(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    chosen = _select(root)
    # The raw-string fixture and the message that mention `cfg(windows)` are not predicates.
    assert _found(chosen, "remote") == [
        ("pipe", "drive_paths"),
        ("remote", "tests::named_pipe"),
        ("remote-service", "tests::service_entry"),
    ]
    assert [t.label() for t in chosen.targets if t.package == "remote"] == [
        "remote lib",
        "remote bin remote-service",
        "remote test pipe",
    ]
    assert chosen.cargo_args() == [
        "cargo", "test", "--no-fail-fast", "-p", "ovstorage", "-p", "remote", "--lib",
        "--test", "dir", "--test", "gated_decl", "--test", "inner_gated",
        "--test", "watch_topology", "--test", "win", "--bin", "remote-service", "--test", "pipe",
    ]


def test_a_package_another_make_target_runs_is_not_run_again(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    chosen = _select(root)
    cache = {t.target for t in chosen.tests if t.target.package == "ovstorage-cache"}
    assert sorted(t.label() for t in cache) == ["ovstorage-cache lib", "ovstorage-cache test crash"]
    # `--features test-seams` in the recipe reaches the target that requires it.
    assert {chosen.where(t) for t in cache} == {"test-byte-cache-protocol"}
    assert not cache & set(chosen.targets)
    assert "ovstorage-cache" not in chosen.cargo_args()


@pytest.mark.parametrize(
    "recipe",
    [
        "cargo test -p ovstorage-cache --features test-seams -- --skip sharing",
        "cargo test -p ovstorage-cache --features test-seams --test crash",
        "cargo test -p $(CACHE) --features test-seams",
        "$(OV)/byte_cache.py",
    ],
)
def test_a_recipe_that_may_not_run_a_target_leaves_it_to_the_selection(tmp_path, monkeypatch, recipe):
    root = _tree(tmp_path, monkeypatch)
    makefile = root / "Makefile"
    makefile.write_text(
        makefile.read_text().replace("\tcargo test -p ovstorage-cache --features test-seams\n", f"\t{recipe}\n")
    )
    chosen = gate.select(root, _without_required_features(root))
    assert "ovstorage-cache lib" in [t.label() for t in chosen.targets]


def _without_required_features(root):
    return [dataclasses.replace(t, required_features=()) for t in gate.workspace_targets(root)]


def test_a_target_whose_required_features_the_recipe_omits_is_not_run_there(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    makefile = root / "Makefile"
    makefile.write_text(makefile.read_text().replace(" --features test-seams", ""))
    # The selection must run the target and cannot enable the feature either.
    with pytest.raises(TaskError, match="ovstorage-cache test crash.*require"):
        _select(root)


def test_coverage_counts_only_when_both_workflows_run_the_make_target(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    _edit(root, "release-candidate.yml", "run: make test-byte-cache-protocol", "run: true")
    chosen = gate.select(root, _without_required_features(root))
    assert "ovstorage-cache lib" in [t.label() for t in chosen.targets]


def test_cargo_test_invocations_are_read_from_recipe_lines():
    one = gate._cargo_test("@FOO=1 cargo +nightly test --no-fail-fast -pa --package=b -F x,y --lib --test t")
    assert one.packages == {"a", "b"} and one.features == {"x", "y"}
    assert one.filters == {("lib", None), ("test", "t")}
    ws = gate._cargo_test("cargo test --workspace --exclude c --all-features")
    assert ws.workspace and ws.excluded == {"c"} and ws.all_features and not ws.filters
    assert gate._cargo_test("cargo test") is None  # the root package only; this workspace has none


@pytest.mark.parametrize(
    "line",
    [
        "cargo test -p a sharing",  # a positional libtest filter
        "cargo test -p a --no-run",  # builds, runs nothing
        "cargo test -p a -- --skip sharing",
        "cargo test -p a -- --exact x",
        "cargo test -p a -- --ignored",
        "cargo test -p a --target x86_64-unknown-linux-gnu",
        "cargo test -p a --no-default-features",
        "cargo test -p a --some-future-option",
        "cargo test -p a --features",  # an option missing its value
        "cargo test -p a || true",
        "cargo test -p a; true",
        "cargo test -p a | tee log",
        "-cargo test -p a",  # make ignores its failure
        "cargo test -p $(PKG)",
        "cargo build -p a",
    ],
)
def test_a_recipe_line_that_may_not_run_every_test_runs_nothing(line):
    assert gate._cargo_test(line) is None


@pytest.mark.parametrize(
    "recipe",
    [
        "cargo test -p ovstorage-cache --features test-seams sharing",
        "cargo test -p ovstorage-cache --features test-seams --no-run",
    ],
)
def test_a_filtered_or_build_only_recipe_credits_nothing(tmp_path, monkeypatch, recipe):
    root = _tree(tmp_path, monkeypatch)
    makefile = root / "Makefile"
    makefile.write_text(
        makefile.read_text().replace("\tcargo test -p ovstorage-cache --features test-seams\n", f"\t{recipe}\n")
    )
    chosen = gate.select(root, _without_required_features(root))
    assert "ovstorage-cache lib" in [t.label() for t in chosen.targets]


@pytest.mark.parametrize(
    "step",
    [
        "        if: false\n        run: make test-byte-cache-protocol",
        "        if: runner.os == 'Linux'\n        run: make test-byte-cache-protocol",
        "        continue-on-error: true\n        run: make test-byte-cache-protocol",
        "        working-directory: elsewhere\n        run: make test-byte-cache-protocol",
        "        run: |\n          make test-byte-cache-protocol\n          true",
        "        run: make test-byte-cache-protocol || true",
        "        run: make -n test-byte-cache-protocol",
        "        run: make -k test-byte-cache-protocol",
        "        run: make -C other test-byte-cache-protocol",
    ],
)
def test_a_step_that_may_skip_or_swallow_its_tests_credits_nothing(tmp_path, monkeypatch, step):
    root = _tree(tmp_path, monkeypatch)
    for name in ("verify.yml", "release-candidate.yml"):
        _edit(root, name, "        run: make test-byte-cache-protocol", step)
    chosen = gate.select(root, _without_required_features(root))
    assert "ovstorage-cache lib" in [t.label() for t in chosen.targets]


@pytest.mark.parametrize(
    "step",
    [
        "        if: always()\n        run: make -j4 test-byte-cache-protocol",
        "        if: ${{ always() }}\n        continue-on-error: false\n        run: make test-byte-cache-protocol",
        "        shell: bash\n        run: OVSTORAGE_X=1 make test-byte-cache-protocol",
    ],
)
def test_a_step_that_always_runs_and_gates_credits_its_make_target(tmp_path, monkeypatch, step):
    root = _tree(tmp_path, monkeypatch)
    for name in ("verify.yml", "release-candidate.yml"):
        _edit(root, name, "        run: make test-byte-cache-protocol", step)
    chosen = _select(root)
    assert chosen.where(next(t for t in chosen.elsewhere if t.label() == "ovstorage-cache lib")) == (
        "test-byte-cache-protocol"
    )


@pytest.mark.parametrize(
    "step",
    [
        "        if: false\n        run: make test-windows-selection",
        "        continue-on-error: true\n        run: make test-windows-selection",
        "        run: make test-windows-selection || true",
        "        run: make -n test-windows-selection",
    ],
)
def test_a_selection_step_that_may_skip_or_swallow_its_tests_is_rejected(tmp_path, monkeypatch, step):
    root = _tree(tmp_path, monkeypatch)
    _edit(root, "verify.yml", "        run: make test-windows-selection\n  macos", f"{step}\n  macos")
    with pytest.raises(TaskError, match="verify.yml.*may not run it or may not fail on it"):
        gate.validate()


def test_a_selection_whose_binaries_cargo_output_cannot_tell_apart_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    targets = gate.workspace_targets(root)
    remote = root / "ovstorage-remote" / "remote"
    (remote / "tests" / "win.rs").write_text(_WIN_TARGET, encoding="utf-8")
    clash = _target("remote", remote, "test", "win", remote / "tests" / "win.rs")
    with pytest.raises(TaskError, match="cannot tell apart"):
        gate.select(root, [*targets, clash])


def test_a_windows_test_in_a_bench_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    remote = root / "ovstorage-remote" / "remote"
    (remote / "benches").mkdir()
    (remote / "benches" / "b.rs").write_text(_WIN_TARGET, encoding="utf-8")
    bench = _target("remote", remote, "other", "b", remote / "benches" / "b.rs")
    with pytest.raises(TaskError, match="(?s)does not run.*benches/b.rs"):
        gate.select(root, [*gate.workspace_targets(root), bench])


def test_a_known_failing_portable_test_is_listed_but_skipped_exactly(tmp_path, monkeypatch, capsys):
    root = _tree(tmp_path, monkeypatch)
    monkeypatch.setattr(gate, "KNOWN_FAILING", {("remote", "lib", "tests::fixture_text_is_not_a_predicate"): "#13"})
    chosen = _select(root)
    assert {(t.label(), p) for t, p in chosen.excluded} == {("remote lib", "tests::fixture_text_is_not_a_predicate")}
    args = chosen.cargo_args()
    # The exclusion skips no Windows-specific test.
    skipped = {args[i + 1] for i, arg in enumerate(args) if arg == "--skip"}
    assert chosen.run_here()
    assert not skipped & {t.path for t in chosen.run_here()}
    assert args[args.index("--") :] == ["--", "--exact", "--skip", "tests::fixture_text_is_not_a_predicate"]
    gate.validate()
    out = capsys.readouterr().out
    assert "compiled but not run (1):" in out
    assert "#13: remote lib tests::fixture_text_is_not_a_predicate" in out


@pytest.mark.parametrize(
    "key",
    [
        ("remote", "bin remote-service", "tests::service_entry"),  # gated by #[cfg(windows)]
        ("remote", "lib", "tests::named_pipe"),  # branches on cfg!(windows)
        ("ovstorage", "test inner_gated", "whole_file"),  # a file-level #![cfg(windows)]
    ],
)
def test_a_known_failing_entry_for_a_windows_specific_test_is_rejected(tmp_path, monkeypatch, key):
    root = _tree(tmp_path, monkeypatch)
    monkeypatch.setattr(gate, "KNOWN_FAILING", {key: "#12"})
    with pytest.raises(TaskError, match="is a Windows-specific test, which must run on Windows"):
        _select(root)


def test_a_known_failing_path_another_run_target_shares_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    remote = root / "ovstorage-remote" / "remote"
    (remote / "src" / "lib.rs").write_text(_REMOTE_LIB + "\n#[test]\nfn portable() {}\n", encoding="utf-8")
    monkeypatch.setattr(gate, "KNOWN_FAILING", {("remote", "lib", "portable"): "#12"})
    # `portable` is also a test in ovstorage's `win` target, so `--skip` would reach it there.
    with pytest.raises(TaskError, match="(?s)`remote lib portable`.*`ovstorage test win`.*also has"):
        _select(root)


@pytest.mark.parametrize(
    "entry, message",
    [
        ((("remote", "lib", "tests::fixture_text_is_not_a_predicate"), ""), "names no tracking issue"),
        ((("remote", "lib", "tests::fixture_text_is_not_a_predicate"), "see issue"), "names no tracking issue"),
        ((("remote", "lib", "tests::renamed_away"), "#12"), "is stale"),
        ((("remote", "test remote_portable", "portable"), "#12"), "is stale"),  # a target the selection does not run
        ((("gone", "lib", "tests::fixture_text_is_not_a_predicate"), "#12"), "is stale"),
    ],
)
def test_a_bad_known_failing_entry_is_rejected(tmp_path, monkeypatch, entry, message):
    root = _tree(tmp_path, monkeypatch)
    key, issue = entry
    monkeypatch.setattr(gate, "KNOWN_FAILING", {key: issue})
    with pytest.raises(TaskError, match=message):
        _select(root)


def test_without_known_failing_entries_nothing_is_skipped(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    assert "--" not in _select(root).cargo_args()


_PLATFORM_VALUES = """\
mod values;

/// Whether the host folds file paths; decided by the platform.
const HOST_FOLDS: bool = cfg!(windows);

#[cfg(windows)]
static SEPARATOR: char = '\\\\';
#[cfg(not(windows))]
static SEPARATOR: char = '/';

const PORTABLE_LIMIT: usize = 4;

#[test]
fn branches_on_a_platform_constant() {
    if HOST_FOLDS {
        return;
    }
}

#[test]
fn uses_a_gated_static_pair() {
    assert!(SEPARATOR != ' ');
}

#[test]
fn uses_a_value_defined_in_another_file() {
    assert!(values::SPLIT_ON_DRIVE || !values::SPLIT_ON_DRIVE);
}

#[test]
fn names_it_only_in_text() {
    // HOST_FOLDS is irrelevant here.
    let s = "HOST_FOLDS";
    assert_eq!(s.len(), PORTABLE_LIMIT + 6);
}

#[test]
fn shares_a_prefix_only() {
    let HOST_FOLDS_X = 1;
    assert_eq!(HOST_FOLDS_X, 1);
}
"""

_PLATFORM_VALUES_MOD = """\
pub(crate) const SPLIT_ON_DRIVE: bool = cfg!(target_os = "windows");
"""


def test_a_test_branching_on_a_platform_value_is_windows_specific(tmp_path, monkeypatch):
    root = _tree(
        tmp_path,
        monkeypatch,
        extra_tests={"platform.rs": _PLATFORM_VALUES, "values.rs": _PLATFORM_VALUES_MOD},
    )
    remote = root / "ovstorage-remote" / "remote"
    crate = root / "ovstorage-core" / "ovstorage"
    targets = [*gate.workspace_targets(root), _target("ovstorage", crate, "test", "platform", crate / "tests" / "platform.rs")]
    assert remote.is_dir()
    chosen = gate.select(root, targets)
    assert [p for name, p in _found(chosen, "ovstorage", "test") if name == "platform"] == [
        "branches_on_a_platform_constant",
        "uses_a_gated_static_pair",
        "uses_a_value_defined_in_another_file",
    ]


_TEST_MACROS = """\
macro_rules! child_test {
    ($(#[$attr:meta])* fn $name:ident() => $body:block) => {
        $(#[$attr])*
        #[test]
        fn $name() $body
    };
}

macro_rules! contract {
    ($(#[$meta:meta])* $name:ident => $function:ident) => {
        child_test! {
            $(#[$meta])*
            fn $name() => {
                assert_eq!($function(), 0);
            }
        }
    };
}

macro_rules! not_a_test {
    ($name:ident) => {
        fn $name() {}
    };
}

child_test! {
    #[cfg(windows)]
    /// Gated inside the invocation.
    fn gated_through_a_macro() => {
        assert!(true);
    }
}

child_test! {
    fn portable_through_a_macro() => {
        assert!(true);
    }
}

contract!(
    #[cfg(windows)]
    gated_through_a_nested_macro => windows_contract
);

contract!(portable_through_a_nested_macro => portable_contract);

#[cfg(windows)]
not_a_test!(a_plain_function);

mod inner {
    child_test! {
        #[cfg(windows)]
        fn gated_inside_a_module() => {
            assert!(true);
        }
    }
}

child_test! {
    fn returns_early_unless_windows_through_a_macro() => {
        if cfg!(not(windows)) {
            return;
        }
        assert!(true);
    }
}

external_macro! {
    #[cfg(windows)]
    #[test]
    fn gated_inside_an_unknown_macro() {
        assert!(true);
    }
}
"""


def test_a_test_a_macro_defines_is_found(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch, extra_tests={"macros.rs": _TEST_MACROS})
    crate = root / "ovstorage-core" / "ovstorage"
    targets = [*gate.workspace_targets(root), _target("ovstorage", crate, "test", "macros", crate / "tests" / "macros.rs")]
    chosen = gate.select(root, targets)
    assert [p for name, p in _found(chosen, "ovstorage", "test") if name == "macros"] == [
        "gated_inside_an_unknown_macro",
        "gated_through_a_macro",
        "gated_through_a_nested_macro",
        "inner::gated_inside_a_module",
        "returns_early_unless_windows_through_a_macro",
    ]
    # Every test the target defines, portable ones included, is in its
    # inventory, and a macro that defines no test adds nothing.
    _, _, paths = gate._walk(targets[-1], root)
    assert {"portable_through_a_macro", "portable_through_a_nested_macro"} <= paths
    assert "a_plain_function" not in paths


def test_literals_and_comments_are_not_predicates():
    assert not gate._mentions_windows('let s = "cfg(windows)";', gating=False)
    assert not gate._mentions_windows('let s = r##"\n#[cfg(windows)]\n"##;', gating=False)
    assert not gate._mentions_windows("/* cfg!(windows) /* nested */ */ let c = '\"';", gating=False)
    assert not gate._mentions_windows('#[cfg(feature = "windows")]', gating=True)
    assert gate._mentions_windows('#[cfg(target_os = "windows")]', gating=True)
    # A char literal holding a quote does not open a string that hides what follows.
    assert gate._mentions_windows("let q = '\"'; if cfg!(windows) {}", gating=False)
    # A lifetime is not a char literal.
    assert gate._mentions_windows("fn f<'a>(x: &'a str) { if cfg!(windows) {} }", gating=False)


def test_a_path_attribute_is_followed(tmp_path, monkeypatch):
    root = _tree(
        tmp_path,
        monkeypatch,
        extra_tests={
            "portable.rs": '#[path = "helpers/windows_cases.rs"]\nmod cases;\n',
            "helpers/windows_cases.rs": _WIN_TARGET,
        },
    )
    assert ("portable", "cases::drive_paths") in _found(_select(root), "ovstorage")


def test_the_live_shape_passes(tmp_path, monkeypatch):
    _tree(tmp_path, monkeypatch)
    gate.validate()


def test_a_windows_test_in_a_file_no_target_compiles_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch, extra_tests={"orphan/mod.rs": _WIN_TARGET})
    with pytest.raises(TaskError, match="orphan/mod.rs"):
        _select(root)


def test_a_file_no_target_compiles_is_rejected_for_a_test_macro_defined_elsewhere(tmp_path, monkeypatch):
    # The macro is defined in a file a target compiles; the file that uses it
    # is compiled by none, and its only test is Windows-gated.
    orphan = 'child_test! {\n    #[cfg(windows)]\n    fn orphaned_through_a_macro() => {\n        assert!(true);\n    }\n}\n'
    root = _tree(tmp_path, monkeypatch, extra_tests={"macros.rs": _TEST_MACROS, "orphan_macro/mod.rs": orphan})
    crate = root / "ovstorage-core" / "ovstorage"
    targets = [*gate.workspace_targets(root), _target("ovstorage", crate, "test", "macros", crate / "tests" / "macros.rs")]
    with pytest.raises(TaskError, match="orphan_macro/mod.rs"):
        gate.select(root, targets)


@pytest.mark.parametrize(
    "recipe",
    [
        "\tcargo test -p ovstorage --lib\n",
        "\t$(OV)/test_windows_selection.py\n\tcargo test -p ovstorage --test extra\n",
        None,
    ],
)
def test_a_changed_or_missing_make_recipe_is_rejected(tmp_path, monkeypatch, recipe):
    root = _tree(tmp_path, monkeypatch)
    makefile = root / "Makefile"
    text = makefile.read_text()
    old = "test-windows-selection:\n\t$(OV)/test_windows_selection.py\n"
    makefile.write_text(text.replace(old, "" if recipe is None else f"test-windows-selection:\n{recipe}"))
    with pytest.raises(TaskError, match="recipe"):
        gate.validate()


@pytest.mark.parametrize("workflow", ["verify.yml", "release-candidate.yml"])
def test_a_job_that_does_not_run_the_make_target_is_rejected(tmp_path, monkeypatch, workflow):
    root = _tree(tmp_path, monkeypatch)
    path = root / ".github" / "workflows" / workflow
    path.write_text(path.read_text().replace("run: make test-windows-selection\n  macos", "run: true\n  macos"))
    with pytest.raises(TaskError, match=f"{workflow}.*in 0 steps"):
        gate.validate()


def test_a_missing_job_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    path = root / ".github" / "workflows" / "release-candidate.yml"
    path.write_text(path.read_text().replace("c-source-windows:", "c-source-win:"))
    with pytest.raises(TaskError, match="no `c-source-windows` job"):
        gate.validate()


@pytest.mark.parametrize("command", ["cargo test -p ovstorage --test win", "cargo test -p remote", "cargo nextest run"])
def test_a_direct_test_run_in_the_job_is_rejected(tmp_path, monkeypatch, command):
    root = _tree(tmp_path, monkeypatch)
    path = root / ".github" / "workflows" / "verify.yml"
    path.write_text(
        path.read_text().replace(
            "      - name: Test the ovstorage",
            f"      - run: {command}\n      - name: Test the ovstorage",
        )
    )
    with pytest.raises(TaskError, match="outside a make target"):
        gate.validate()


def _edit(root, workflow, old, new):
    path = root / ".github" / "workflows" / workflow
    text = path.read_text()
    assert old in text
    path.write_text(text.replace(old, new, 1))


def test_make_targets_reads_every_invocation():
    command = "FOO=1 make -C dir a b X=1 && make --jobs=4 c; echo make d | tee out"
    assert gate.make_targets(command) == {"a", "b", "c"}


def test_a_scan_that_finds_no_integration_test_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    for f in root.glob("ovstorage-*/*/tests/**/*.rs"):
        f.write_text("#[test]\nfn portable() {}\n", encoding="utf-8")
    with pytest.raises(TaskError, match="integration target; the scan.*checked nothing"):
        _select(root)


def test_a_scan_that_finds_no_lib_test_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    for f in root.glob("ovstorage-*/*/src/**/*.rs"):
        f.write_text("fn main() {}\n", encoding="utf-8")
    with pytest.raises(TaskError, match="lib target; the scan.*checked nothing"):
        _select(root)


def test_a_renamed_also_on_windows_target_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    targets = [t for t in gate.workspace_targets(root) if t.name != "watch_topology"]
    with pytest.raises(TaskError, match="ALSO_ON_WINDOWS"):
        gate.select(root, targets)


def test_a_selected_target_with_required_features_is_rejected(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    targets = [
        dataclasses.replace(t, required_features=("extra",)) if t.name == "win" else t
        for t in gate.workspace_targets(root)
    ]
    with pytest.raises(TaskError, match="required-features"):
        gate.select(root, targets)


def test_workspace_targets_reads_cargo_metadata(tmp_path, monkeypatch):
    crate = tmp_path / "ovstorage-core" / "ovstorage"
    other = tmp_path / "other"
    metadata = {
        "packages": [
            {
                "name": "other",
                "manifest_path": str(other / "Cargo.toml"),
                "targets": [
                    {"kind": ["cdylib", "rlib"], "name": "other", "src_path": str(other / "src/lib.rs")},
                    {"kind": ["bin"], "name": "other-cli", "src_path": str(other / "src/main.rs")},
                    {"kind": ["custom-build"], "name": "build-script-build", "src_path": str(other / "build.rs")},
                ],
            },
            {
                "name": "ovstorage",
                "manifest_path": str(crate / "Cargo.toml"),
                "targets": [
                    {"kind": ["lib"], "name": "ovstorage", "src_path": str(crate / "src/lib.rs")},
                    {"kind": ["test"], "name": "win", "src_path": str(crate / "tests/win.rs"),
                     "required-features": ["x"]},
                    {"kind": ["bench"], "name": "b", "src_path": str(crate / "benches/b.rs")},
                ],
            },
        ]
    }
    monkeypatch.setattr(gate, "capture", lambda *a, **k: json.dumps(metadata))
    assert gate.workspace_targets(tmp_path) == [
        _target("other", other, "lib", "other", other / "src/lib.rs"),
        _target("other", other, "bin", "other-cli", other / "src/main.rs"),
        _target("other", other, "other", "build-script-build", other / "build.rs"),
        _target("ovstorage", crate, "lib", "ovstorage", crate / "src/lib.rs"),
        _target("ovstorage", crate, "test", "win", crate / "tests/win.rs", ("x",)),
        _target("ovstorage", crate, "other", "b", crate / "benches/b.rs"),
    ]


_CARGO_OUTPUT = """\
   Compiling ovstorage v0.5.0
     Running unittests src\\lib.rs (target\\debug\\deps\\ovstorage-0123abcd.exe)
running 2 tests
test file::tests::gated_by_attribute ... ok
test file::tests::portable ... ok
     Running tests\\win.rs (target\\debug\\deps\\win-89abcdef.exe)
running 1 test
test drive_paths ... ignored, needs a share
     Running tests/dir/main.rs (target/debug/deps/dir-0f0f0f0f)
test inner::branches ... FAILED
\x1b[1m\x1b[92m     Running\x1b[0m tests\\coloured.rs (target\\debug\\deps\\coloured-1234abcd.exe)
test coloured_case ... ok
     Running tests/two-words.rs (target/debug/deps/two_words-0123abcd)
test hyphenated_case ... ok
     Running unittests src/main.rs (target/debug/deps/ovstorage-fedcba98)
test tests::bin_case ... ok
"""


def _runner_target(kind, name, source):
    return _target("ovstorage", gate.Path("/p"), kind, name, gate.Path("/p") / source)


def test_the_runner_reads_results_per_binary_and_source():
    assert runner.reported(_CARGO_OUTPUT) == {
        ("ovstorage", "src/lib.rs", "file::tests::gated_by_attribute"): "ok",
        ("ovstorage", "src/lib.rs", "file::tests::portable"): "ok",
        ("win", "tests/win.rs", "drive_paths"): "ignored",
        ("dir", "tests/dir/main.rs", "inner::branches"): "FAILED",
        ("coloured", "tests/coloured.rs", "coloured_case"): "ok",
        ("two_words", "tests/two-words.rs", "hyphenated_case"): "ok",
        ("ovstorage", "src/main.rs", "tests::bin_case"): "ok",
    }


def test_the_runner_returns_ignored_and_rejects_unreported_or_failed_tests():
    lib = _runner_target("lib", "ovstorage", "src/lib.rs")
    passed = gate.WindowsTest(lib, "file::tests::gated_by_attribute", "a.rs:1")
    ignored = gate.WindowsTest(_runner_target("test", "win", "tests/win.rs"), "drive_paths", "b.rs:1")
    coloured = gate.WindowsTest(_runner_target("test", "coloured", "tests/coloured.rs"), "coloured_case", "e.rs:1")
    hyphenated = gate.WindowsTest(
        _runner_target("test", "two-words", "tests/two-words.rs"), "hyphenated_case", "f.rs:1"
    )
    bin_case = gate.WindowsTest(_runner_target("bin", "ovstorage", "src/main.rs"), "tests::bin_case", "g.rs:1")
    assert runner.check_reported([passed, ignored, coloured, hyphenated, bin_case], _CARGO_OUTPUT) == [ignored]
    # The same path in another target does not count for this one, nor does a
    # lib result for the bin of the same stem.
    absent = gate.WindowsTest(_runner_target("test", "win", "tests/win.rs"), "file::tests::gated_by_attribute", "c.rs:1")
    bin_absent = gate.WindowsTest(_runner_target("bin", "ovstorage", "src/main.rs"), passed.path, "h.rs:1")
    failed = gate.WindowsTest(_runner_target("test", "dir", "tests/dir/main.rs"), "inner::branches", "d.rs:1")
    with pytest.raises(TaskError) as excinfo:
        runner.check_reported([passed, absent, bin_absent, failed], _CARGO_OUTPUT)
    message = str(excinfo.value)
    assert "not reported" in message and "FAILED" in message and "h.rs:1" in message
    assert "a.rs:1" not in message


def test_a_literal_block_runs_each_line_and_a_blank_line_breaks_a_folded_one():
    assert gate._script(["|", "echo  a", "make b"]) == "echo a\nmake b"
    assert gate._script([">-", "echo a", "make b", "", "make c"]) == "echo a make b\nmake c"
    assert gate.make_targets(gate._script([">", "echo", "make b"])) == set()


def test_a_folded_block_that_prints_the_selection_target_does_not_count(tmp_path, monkeypatch):
    root = _tree(tmp_path, monkeypatch)
    _edit(
        root,
        "release-candidate.yml",
        "        run: make test-windows-selection\n  macos",
        "        run: >\n          echo\n          make test-windows-selection\n  macos",
    )
    with pytest.raises(TaskError, match="release-candidate.yml.*in 0 steps"):
        gate.validate()


@pytest.mark.parametrize("quoted", ['"make test-windows-selection"', "'make test-windows-selection'"])
def test_a_quoted_run_value_counts_for_the_plumbing(tmp_path, monkeypatch, quoted):
    root = _tree(tmp_path, monkeypatch)
    for name in ("verify.yml", "release-candidate.yml"):
        _edit(root, name, "        run: make test-windows-selection\n  macos", f"        run: {quoted}\n  macos")
    gate.validate()


def test_quoted_scalars_lose_their_quotes_and_apply_their_escapes():
    assert gate._script(["\"make a\""]) == "make a"
    assert gate._script(["'it''s'"]) == "it's"
    assert gate._script(['"echo \\"x\\"\\nmake a"']) == 'echo "x"\nmake a'
    assert gate._script(['"make', 'a"']) == "make a"
