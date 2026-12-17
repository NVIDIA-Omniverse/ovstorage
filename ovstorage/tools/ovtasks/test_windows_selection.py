# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Run the Windows CI test selection: every workspace target that carries a
Windows-specific test and that no other make target of the `c-source-windows`
job already runs, in one `cargo test` invocation.

The selection is derived from the tests by `_windows_test_selection.select`.
The test plugins are staged once first (`build-test-plugins`) and the run sets
`OVSTORAGE_REQUIRE_TEST_PLUGINS=1`, so a test whose fixture is missing fails
instead of reporting a skip as a pass. On Windows the run's output must report
every Windows-specific test of the selected targets as passed (or explicitly
ignored); one the run never reports fails the task, because the scan and the
compiler then disagree about which tests exist.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys

import _test_plugins
import _windows_test_selection as selection
from _repo import TaskError, repo_root, run_task

# cargo's `Running [unittests ]<source> (<path>/deps/<binary>-<hash>[.exe])` line.
_RUNNING = re.compile(
    r"^\s*Running\s+(?:unittests\s+)?(?P<source>\S+)\s+\(.*[/\\]deps[/\\](?P<binary>[\w-]+?)-[0-9a-f]+(?:\.exe)?\)\s*$"
)
_RESULT = re.compile(r"^test (?P<path>\S+) \.\.\. (?P<status>ok|ignored|FAILED)\b")
# SGR colour sequences: the workflows set CARGO_TERM_COLOR=always, which wraps
# cargo's status words even when its output is piped.
_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")


def reported(output: str) -> dict[tuple[str, str, str], str]:
    """`(binary, source, test path) -> status` for every libtest result line in
    `output`; `binary` is the test binary's stem and `source` the root source
    file cargo names for it, relative to its package."""
    results: dict[tuple[str, str, str], str] = {}
    current = None
    for line in _ANSI.sub("", output).splitlines():
        running = _RUNNING.match(line)
        if running:
            current = (running.group("binary").replace("-", "_"), running.group("source").replace("\\", "/"))
            continue
        result = _RESULT.match(line)
        if result and current is not None:
            results[(*current, result.group("path"))] = result.group("status")
    return results


def check_reported(tests: list[selection.WindowsTest], output: str) -> list[selection.WindowsTest]:
    """The Windows-specific tests the run ignored; raises for any it did not pass."""
    results = reported(output)

    def status(t: selection.WindowsTest) -> str:
        return results.get((t.target.binary(), t.target.source(), t.path), "not reported")

    missing = [t for t in tests if status(t) not in ("ok", "ignored")]
    if missing:
        listing = "\n  ".join(f"{t.source}: {t.target.label()} {t.path} ({status(t)})" for t in missing)
        raise TaskError(f"Windows-specific tests the Windows run did not pass:\n  {listing}")
    return [t for t in tests if status(t) == "ignored"]


def main() -> None:
    root = repo_root()
    chosen = selection.select(root)
    here = chosen.run_here()
    print(f"Windows-specific tests in the workspace ({len(chosen.tests)}):")
    for t in chosen.tests:
        print(f"  make {chosen.where(t.target)}: {t.target.label()} {t.path}  [{t.source}]")
    selection.print_excluded(chosen)
    print("Targets this task runs:")
    for target in chosen.runs:
        print(f"  {target.label()}" + ("" if target in chosen.targets else "  (cargo's flags reach it too)"))
    _test_plugins.stage()

    args = chosen.cargo_args()
    print("+ OVSTORAGE_REQUIRE_TEST_PLUGINS=1 " + " ".join(args), flush=True)
    # stderr joins stdout so cargo's `Running` lines and the test binaries'
    # result lines arrive in one ordered stream.
    process = subprocess.Popen(
        args,
        cwd=root,
        env={**os.environ, "OVSTORAGE_REQUIRE_TEST_PLUGINS": "1"},
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    assert process.stdout is not None
    captured = []
    for raw in process.stdout:
        line = raw.decode("utf-8", "replace")
        captured.append(line)
        sys.stdout.write(line)
        sys.stdout.flush()
    if process.wait() != 0:
        raise TaskError(f"{' '.join(args)} failed")

    if sys.platform != "win32":
        print(f"not Windows: the {len(here)} Windows-specific tests are not required to be reported")
        return
    ignored = check_reported(here, "".join(captured))
    for t in ignored:
        print(f"notice: Windows-specific test ignored: {t.target.label()} {t.path} [{t.source}]")
    print(f"all {len(here)} Windows-specific tests of the selection reported ({len(ignored)} ignored)")


if __name__ == "__main__":
    run_task(main)
