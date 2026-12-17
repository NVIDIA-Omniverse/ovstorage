# SPDX-FileCopyrightText: Copyright (c) 2026 NVIDIA CORPORATION & AFFILIATES. All rights reserved.
# SPDX-License-Identifier: Apache-2.0

"""Repair the parts of ``make verify`` that have a mechanical fix.

Some verify gates go red without anyone changing the code. RustSec publishes an
advisory, or a crate is yanked, and ``cargo deny`` fails on main and on every
open pull request at once. Most of those clear with a semver-compatible
``cargo update -p <crate>@<version>``, which then leaves the generated table in
``THIRD_PARTY_NOTICES.md`` stale. The other gates handled here already have a
regenerator that is their documented fix: the notices table, rustfmt, taplo and
the cbindgen headers.

:func:`run` applies each fixer to the working tree, re-runs the checks those
fixers answer to, and reports both. Whatever a fixer cannot clear -- an
advisory with no fixed semver-compatible release, a license or ban finding, a
regenerator that errors -- is reported as still failing and the task exits
non-zero. Choosing between a breaking upgrade and a reasoned ``deny.toml``
ignore is a person's decision, not this module's.

Nothing here compiles or runs workspace or dependency code. ``cargo update``,
``cargo deny``, ``cargo metadata``, rustfmt, taplo and cbindgen (``parse_deps``,
no macro expansion) read sources and the registry index only. That is what lets
``.github/workflows/verify-autofix.yml`` run this in a job that holds a write
token; the pull request that job opens is where ``make verify`` builds the
updated dependencies.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

import _headers
import _notices
from _repo import TaskError, capture, repo_root, require_tool
from _repo import run as run_command

# A fixed release can depend on a crate that is itself flagged, so the advisory
# pass re-checks after each round of updates. A round only tries specs no
# earlier round tried, so this bound is a backstop rather than a tuning knob.
_MAX_ADVISORY_ROUNDS = 3

_LOCK_PACKAGE = re.compile(
    r'^name = "([^"]+)"\r?\nversion = "([^"]+)"\r?$', re.MULTILINE
)
# A diagnostic label's span names the crate as `<name> <version> <source>`.
# Requiring the source keeps a license expression such as `MIT OR Apache-2.0`
# from being read as a crate called `MIT`.
_LABEL_SPAN = re.compile(r"^(\S+) ([0-9]\S*) (?:registry|git|sparse)\+")

# The make targets in `verify` whose failure this module can repair. The
# verify-autofix workflow reads this to decide whether a red verify job on
# main needs a person even when `run` finds nothing to change.
MECHANICAL_TARGETS = (
    "cargo-deny",
    "verify-third-party-notices-clean",
    "fmt-check",
    "fmt-toml-check",
    "verify-headers-clean",
)


@dataclass(frozen=True)
class Finding:
    """One error-severity cargo-deny diagnostic, attributed to a crate when it
    names one."""

    check: str
    message: str
    crate: str | None = None
    version: str | None = None
    advisory: str | None = None
    solution: str | None = None
    path: tuple[str, ...] = ()

    @property
    def spec(self) -> str | None:
        if self.crate is None or self.version is None:
            return None
        return f"{self.crate}@{self.version}"

    @property
    def key(self) -> tuple[str, str | None, str | None]:
        """What the finding is about, without the version: `cargo update` can
        move a crate to a release the same advisory still covers, and that
        finding is the original one, not a new one."""
        return (self.check, self.advisory, self.crate)

    def describe(self, with_crate: bool = True) -> str:
        if self.advisory:
            what = (
                f"[{self.advisory}](https://rustsec.org/advisories/{self.advisory}.html)"
                f" ({self.check})"
            )
        else:
            what = f"`{self.check}`"
        where = f" in `{self.crate}` {self.version}" if self.crate and with_crate else ""
        return f"{what}{where}: {self.message}"


@dataclass
class Result:
    base: str
    initial: list[Finding] = field(default_factory=list)
    final_deny: list[Finding] = field(default_factory=list)
    update_errors: dict[str, str] = field(default_factory=dict)
    lock_changes: list[tuple[str, list[str], list[str]]] = field(default_factory=list)
    regenerated: list[str] = field(default_factory=list)
    residual: list[str] = field(default_factory=list)

    def cleared(self) -> list[Finding]:
        remaining = {f.key for f in self.final_deny}
        return [f for f in self.initial if f.key not in remaining]


def parse_deny_output(text: str) -> list[Finding]:
    """Error-severity findings from ``cargo deny --format json`` stderr.

    Each line is one JSON object; anything else (cargo's own progress output)
    is skipped, and so are diagnostics below error severity, which do not fail
    the gate. A diagnostic that names several crates yields one finding each."""
    findings: list[Finding] = []
    for line in text.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        fields = entry.get("fields") or {}
        if entry.get("type") == "diagnostic" and fields.get("severity") == "error":
            findings.extend(_diagnostic_findings(fields))
        elif entry.get("type") == "log" and str(fields.get("level", "")).upper() == "ERROR":
            findings.append(Finding(check="error", message=str(fields.get("message", ""))))
    return findings


def _diagnostic_findings(fields: dict) -> list[Finding]:
    advisory = (fields.get("advisory") or {}).get("id")
    check = str(fields.get("code") or "error")
    message = str(fields.get("message") or "").strip()
    solution = next(
        (
            note.removeprefix("Solution:").strip()
            for note in fields.get("notes") or []
            if isinstance(note, str) and note.startswith("Solution:")
        ),
        None,
    )
    crates: dict[tuple[str, str], tuple[str, ...]] = {}
    for graph in fields.get("graphs") or []:
        krate = graph.get("Krate") or {}
        if krate.get("name") and krate.get("version"):
            crates.setdefault((krate["name"], krate["version"]), _dependent_path(graph))
    if not crates:
        for label in fields.get("labels") or []:
            match = _LABEL_SPAN.match(str(label.get("span", "")))
            if match:
                crates.setdefault((match.group(1), match.group(2)), ())
    if not crates:
        return [Finding(check, message, advisory=advisory, solution=solution)]
    return [
        Finding(check, message, name, version, advisory, solution, path)
        for (name, version), path in crates.items()
    ]


def _dependent_path(graph: dict) -> tuple[str, ...]:
    """The first chain of dependents from a flagged crate up to a workspace
    member, as `name version` strings: who pulls the crate in."""
    path: list[str] = []
    node = graph
    while node.get("parents"):
        node = node["parents"][0]
        krate = node.get("Krate") or {}
        path.append(f"{krate.get('name')} {krate.get('version')}")
    return tuple(path)


def lock_changes(before: str, after: str) -> list[tuple[str, list[str], list[str]]]:
    """``(crate, removed versions, added versions)`` for every crate whose set
    of locked versions differs between two ``Cargo.lock`` texts."""
    old, new = _lock_versions(before), _lock_versions(after)
    changes = []
    for name in sorted(old.keys() | new.keys()):
        removed = sorted(old.get(name, set()) - new.get(name, set()))
        added = sorted(new.get(name, set()) - old.get(name, set()))
        if removed or added:
            changes.append((name, removed, added))
    return changes


def _lock_versions(text: str) -> dict[str, set[str]]:
    versions: dict[str, set[str]] = {}
    for name, version in _LOCK_PACKAGE.findall(text):
        versions.setdefault(name, set()).add(version)
    return versions


def _deny(root: Path, *checks: str) -> list[Finding]:
    """Run `make cargo-deny`'s command in JSON mode, limited to ``checks``.

    A non-zero exit with nothing parseable (the advisory database could not be
    fetched, say) becomes a finding of its own, so a broken run never reads as
    a clean one."""
    completed = subprocess.run(
        ["cargo", "deny", "--all-features", "--format", "json", "check", *checks],
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stderr = completed.stderr.decode("utf-8", "replace")
    findings = parse_deny_output(stderr)
    if completed.returncode != 0 and not findings:
        tail = " / ".join(stderr.strip().splitlines()[-5:])
        findings = [
            Finding(
                check="error",
                message=f"cargo deny exited {completed.returncode} without a diagnostic: {tail}",
            )
        ]
    return findings


def _cargo_update(root: Path, spec: str) -> str | None:
    """``cargo update -p <spec>``; cargo's error text when it fails, else None."""
    completed = subprocess.run(
        ["cargo", "update", "-p", spec],
        cwd=str(root),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    if completed.returncode == 0:
        return None
    return completed.stderr.decode("utf-8", "replace").strip()


def _snapshot(root: Path) -> dict[str, str]:
    """Content hash of every path ``git status`` reports, so a fixer's own
    effect can be told apart from changes already in the tree."""
    out = capture(
        ["git", "status", "--porcelain=v1", "-z", "--untracked-files=all"],
        cwd=root,
        label="git status",
    )
    snapshot: dict[str, str] = {}
    entries = iter(out.split("\0"))
    for entry in entries:
        if not entry:
            continue
        status, path = entry[:2], entry[3:]
        if status[0] in "RC":
            next(entries, None)  # the rename/copy source follows its target
        file = root / path
        snapshot[path] = (
            hashlib.sha256(file.read_bytes()).hexdigest() if file.is_file() else "-"
        )
    return snapshot


def _touched(before: dict[str, str], after: dict[str, str]) -> list[str]:
    return sorted(p for p in before.keys() | after.keys() if before.get(p) != after.get(p))


def _fixers(root: Path) -> list[tuple[str, str, Callable[[], None]]]:
    """``(short name, description, fixer)``, in the order they run. The notices
    table comes first because a lockfile update leaves it stale."""
    return [
        ("notices", "the `THIRD_PARTY_NOTICES.md` dependency table", _notices.regenerate),
        (
            "rustfmt",
            "Rust formatting (`cargo fmt --all`)",
            lambda: run_command(["cargo", "fmt", "--all"], cwd=root, label="cargo fmt"),
        ),
        (
            "taplo",
            "TOML formatting (`taplo fmt`)",
            # taplo logs every file it formats at INFO; keep the CI log to findings.
            lambda: run_command(
                ["taplo", "fmt"], cwd=root, env={"RUST_LOG": "warn"}, label="taplo fmt"
            ),
        ),
        (
            "headers",
            "the cbindgen C headers",
            lambda: _headers.run(verify_clean=False),
        ),
    ]


def _advisory_pass(root: Path, result: Result) -> None:
    tried: set[str] = set()
    for _ in range(_MAX_ADVISORY_ROUNDS):
        findings = _deny(root, "advisories")
        if not result.initial:
            result.initial = findings
        specs = sorted({f.spec for f in findings if f.spec and f.spec not in tried})
        if not specs:
            return
        for spec in specs:
            tried.add(spec)
            error = _cargo_update(root, spec)
            if error is not None:
                result.update_errors[spec] = error


def _recheck(root: Path, result: Result) -> None:
    result.final_deny = _deny(root)
    for finding in result.final_deny:
        line = f"cargo-deny: {finding.describe()}"
        if finding.spec and finding.check in ("vulnerability", "unsound", "yanked", "notice"):
            line = line.rstrip(".") + "."
            line += (
                f" `cargo update -p {finding.spec}` found no semver-compatible release"
                " that clears it."
            )
            if finding.solution:
                line += f" Advisory's solution: {finding.solution}."
            if finding.path:
                line += f" Pulled in by {' ← '.join(finding.path)}."
        result.residual.append(line)
    try:
        _notices.verify_clean()
    except TaskError as err:
        result.residual.append(f"notices: {err}")
    for name, command in (
        ("fmt-check", ["cargo", "fmt", "--all", "--check"]),
        ("fmt-toml-check", ["taplo", "fmt", "--check"]),
    ):
        completed = subprocess.run(
            command, cwd=str(root), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        if completed.returncode != 0:
            result.residual.append(f"{name}: `{' '.join(command)}` still fails after the fixer ran.")


def title(result: Result) -> str:
    """One-line commit and pull-request title for what :func:`run` changed."""
    moved = [name for name, removed, _added in result.lock_changes if removed]
    if moved:
        ids = sorted({f.advisory for f in result.cleared() if f.advisory})
        if ids:
            reason = _first(ids, 3)
        elif any(f.check == "yanked" for f in result.cleared()):
            reason = "yanked releases"
        else:
            reason = "cargo-deny"
        return f"fix(deps): update {_first(moved, 3)} for {reason}"
    if result.regenerated:
        return f"chore: rerun verify's regenerators ({', '.join(result.regenerated)})"
    return "chore: nothing for verify-autofix to change"


def _first(items: list[str], limit: int) -> str:
    if len(items) <= limit:
        return ", ".join(items)
    return f"{', '.join(items[:limit])} and {len(items) - limit} more"


def render(result: Result, descriptions: dict[str, str]) -> str:
    """The Markdown report. Its first line is an HTML comment carrying a digest
    of the findings and changes, without the base commit, so the workflow can
    tell a new state from a repeat of one it already reported."""
    changed: list[str] = []
    cleared = result.cleared()
    for name, removed, added in result.lock_changes:
        line = f"`{name}` {', '.join(removed) or '(new)'} → {', '.join(added) or '(removed)'}"
        reasons = [
            f.describe(with_crate=False)
            for f in cleared
            if f.crate == name and f.version in removed
        ]
        if reasons:
            line += f", clearing {'; '.join(reasons)}"
        changed.append(line)
    changed.extend(f"Regenerated {descriptions[name]}." for name in result.regenerated)

    digest = hashlib.sha256(
        "\n".join(["changed:", *changed, "residual:", *result.residual]).encode()
    ).hexdigest()[:16]

    out = [f"<!-- verify-autofix digest={digest} -->", f"`make autofix` on `{result.base}`.", ""]
    out += ["### Changed", ""]
    out += [f"- {line}" for line in changed] or ["Nothing."]
    out += ["", "### Still failing", ""]
    if result.residual:
        out += [f"- {line}" for line in result.residual]
        out += [
            "",
            "These need a decision this task does not make. For an advisory, upgrade the"
            " crate that pulls the vulnerable one in, or add an `ignore` entry with a"
            " `reason` to `deny.toml` (the existing entries show the expected depth).",
        ]
    else:
        out += [
            "Nothing among the gates this task re-checks: cargo-deny, the notices"
            " table, rustfmt, taplo and the C headers. The rest of `make verify`"
            " (clippy, doc, cargo-machete, the repository lints) builds the tree, so"
            " it runs in CI, not here.",
        ]
    if result.update_errors:
        out += ["", "<details><summary><code>cargo update</code> errors</summary>", ""]
        for spec, error in sorted(result.update_errors.items()):
            out += [f"- `{spec}`: {error.splitlines()[-1] if error else '(no output)'}"]
        out += ["", "</details>"]
    return "\n".join(out) + "\n"


def run(report_path: Path | None = None, title_path: Path | None = None) -> None:
    root = repo_root()
    require_tool("cargo-deny", "cargo install cargo-deny")
    require_tool("taplo", "cargo install taplo-cli")
    result = Result(
        base=capture(["git", "rev-parse", "--short", "HEAD"], cwd=root, label="git rev-parse").strip()
    )
    lock = root / "Cargo.lock"
    lock_before = lock.read_text(encoding="utf-8")

    _advisory_pass(root, result)
    result.lock_changes = lock_changes(lock_before, lock.read_text(encoding="utf-8"))

    fixers = _fixers(root)
    for name, _description, fix in fixers:
        before = _snapshot(root)
        try:
            fix()
        except TaskError as err:
            result.residual.append(f"{name}: {err}")
            continue
        if _touched(before, _snapshot(root)):
            result.regenerated.append(name)

    _recheck(root, result)

    report = render(result, {name: description for name, description, _fix in fixers})
    print(report)
    if report_path is not None:
        report_path.write_text(report, encoding="utf-8")
    if title_path is not None:
        title_path.write_text(title(result) + "\n", encoding="utf-8")
    if result.residual:
        raise TaskError(
            f"{len(result.residual)} finding(s) still fail verify after the mechanical fixes; see the report above"
        )
